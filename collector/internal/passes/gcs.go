package passes

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"cloud.google.com/go/storage"
	"github.com/zeebo/blake3"
	"google.golang.org/api/iamcredentials/v1"
)

// GCS uses separate repository-specific staging and verified object prefixes.
type GCS struct {
	Client         *storage.Client
	Bucket         string
	Sealed         bool
	ServiceAccount string
	IAM            *iamcredentials.Service
	// Sign is injected by emulator tests. Production uses IAM signBlob.
	Sign func(context.Context, []byte) ([]byte, error)
	Now  func() time.Time
}

func (g *GCS) clock() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func stageName(repo, hash, uploadID string) string {
	return "staging/" + repo + "/" + hash + "/" + uploadID
}
func blobName(repo, hash string) string { return "verified/" + repo + "/" + hash }
func (g *GCS) stageName(repo, hash, uploadID string) string {
	if g.Sealed {
		return "staging/sealed/" + repo + "/" + hash + "/" + uploadID
	}
	return stageName(repo, hash, uploadID)
}

func (g *GCS) blobName(repo, hash string) string {
	if g.Sealed {
		return "verified/sealed/" + repo + "/" + hash
	}
	return blobName(repo, hash)
}

func (g *GCS) object(name string) *storage.ObjectHandle {
	return g.Client.Bucket(g.Bucket).Object(name)
}

func (g *GCS) sign(ctx context.Context, data []byte) ([]byte, error) {
	if g.Sign != nil {
		return g.Sign(ctx, data)
	}
	if g.IAM == nil {
		return nil, errors.New("signer unavailable")
	}
	name := "projects/-/serviceAccounts/" + g.ServiceAccount
	result, err := g.IAM.Projects.ServiceAccounts.SignBlob(name, &iamcredentials.SignBlobRequest{Payload: base64.StdEncoding.EncodeToString(data)}).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(result.SignedBlob)
}

func (g *GCS) signed(ctx context.Context, method, name string, size int64, expires time.Time) (SignedURL, error) {
	headers := map[string]string{}
	options := &storage.SignedURLOptions{GoogleAccessID: g.ServiceAccount, Scheme: storage.SigningSchemeV4, Method: method, Expires: expires, SignBytes: func(b []byte) ([]byte, error) { return g.sign(ctx, b) }}
	if method == http.MethodPut {
		headers["Content-Length"] = strconv.FormatInt(size, 10)
		headers["x-goog-if-generation-match"] = "0"
		options.Headers = []string{"content-length:" + headers["Content-Length"], "x-goog-if-generation-match:0"}
	}
	u, err := storage.SignedURL(g.Bucket, name, options)
	if err != nil {
		return SignedURL{}, err
	}
	return SignedURL{URL: &u, Headers: headers}, nil
}

func (g *GCS) exists(ctx context.Context, name string) (bool, error) {
	_, err := g.object(name).Attrs(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (g *GCS) Exists(ctx context.Context, repo, hash string) (bool, error) {
	return g.exists(ctx, g.blobName(repo, hash))
}

func (g *GCS) Missing(ctx context.Context, repo, hash string, reservation UploadReservation) (SignedURL, error) {
	exists, err := g.exists(ctx, g.blobName(repo, hash))
	if err != nil {
		return SignedURL{}, err
	}
	if exists {
		return SignedURL{Exists: true, Headers: map[string]string{}}, nil
	}
	return g.signed(ctx, http.MethodPut, g.stageName(repo, hash, reservation.UploadID), reservation.Size, reservation.SignedUntil)
}

func (g *GCS) Finalize(ctx context.Context, repo, hash string, reservation UploadReservation) error {
	if g.Sealed {
		return ErrInvalid
	}
	return g.finalize(ctx, repo, hash, hash, reservation, false)
}

func (g *GCS) FinalizeSealed(ctx context.Context, repo, hash, digest string, reservation UploadReservation) error {
	if !g.Sealed || !hashPattern.MatchString(hash) || !hashPattern.MatchString(digest) || reservation.Size < 40 {
		return ErrInvalid
	}
	return g.finalize(ctx, repo, hash, digest, reservation, true)
}

// verifyUpload reads the exact staged bytes once, enforcing the size, digest,
// and sealed header before the immutable generation can be promoted.
func verifyUpload(reader io.Reader, size int64, digest string, sealed bool) error {
	hasher := blake3.New()
	if sealed {
		var header [12]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil || !bytes.Equal(header[:], []byte("stoopsealed\x01")) {
			return ErrInvalid
		}
		_, _ = hasher.Write(header[:])
	}
	n, err := io.Copy(hasher, io.LimitReader(reader, MaxBlobSize+1))
	if err != nil {
		return err
	}
	if sealed {
		n += 12
	}
	actual := fmt.Sprintf("%x", hasher.Sum(nil))
	if n != size || subtle.ConstantTimeCompare([]byte(actual), []byte(digest)) != 1 {
		return ErrInvalid
	}
	return nil
}

func (g *GCS) finalize(ctx context.Context, repo, hash, digest string, reservation UploadReservation, sealed bool) error {
	finalName := g.blobName(repo, hash)
	final := g.object(finalName)
	if exists, err := g.exists(ctx, finalName); err != nil {
		return err
	} else if exists && !sealed {
		return nil
	}
	afterRace := func(original error) error {
		exists, err := g.exists(ctx, finalName)
		if err != nil {
			return err
		}
		if exists {
			return nil
		}
		return original
	}
	stage := g.object(g.stageName(repo, hash, reservation.UploadID))
	attrs, err := stage.Attrs(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return afterRace(ErrNotFound)
	}
	if err != nil {
		return afterRace(err)
	}
	if attrs.Size != reservation.Size || attrs.Size > MaxBlobSize || (attrs.ContentEncoding != "" && attrs.ContentEncoding != "identity") {
		if sealed {
			return ErrInvalid
		}
		return afterRace(ErrInvalid)
	}
	pinned := stage.If(storage.Conditions{GenerationMatch: attrs.Generation}).ReadCompressed(true)
	reader, err := pinned.NewReader(ctx)
	if err != nil {
		return afterRace(err)
	}
	verifyErr := verifyUpload(reader, reservation.Size, digest, sealed)
	closeErr := reader.Close()
	if verifyErr != nil {
		if sealed && errors.Is(verifyErr, ErrInvalid) {
			return verifyErr
		}
		return afterRace(verifyErr)
	}
	if closeErr != nil {
		return afterRace(closeErr)
	}
	copyOp := final.If(storage.Conditions{DoesNotExist: true}).CopierFrom(pinned)
	copyOp.CustomTime = g.clock().UTC()
	copyOp.ContentType = "application/octet-stream"
	copyOp.ContentDisposition = "attachment"
	copyOp.CacheControl = "private, no-store, no-transform"
	_, err = copyOp.Run(ctx)
	if err != nil {
		return afterRace(err)
	}
	// Keep the staging generation occupied until lifecycle deletion: deleting
	// it while the signed URL is valid would permit a replayed create.
	return nil
}

func (g *GCS) Get(ctx context.Context, repo, hash string) (SignedURL, error) {
	exists, err := g.exists(ctx, g.blobName(repo, hash))
	if err != nil {
		return SignedURL{}, err
	}
	if !exists {
		return SignedURL{}, ErrNotFound
	}
	return g.signed(ctx, http.MethodGet, g.blobName(repo, hash), 0, g.clock().Add(5*time.Minute))
}

func (g *GCS) Read(ctx context.Context, repo, hash string, max int64) ([]byte, error) {
	if g.Sealed {
		return nil, ErrInvalid
	}
	reader, err := g.object(g.blobName(repo, hash)).ReadCompressed(true).NewReader(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	b, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrInvalid
	}
	digest := blake3.Sum256(b)
	if subtle.ConstantTimeCompare([]byte(fmt.Sprintf("%x", digest)), []byte(hash)) != 1 {
		return nil, ErrInvalid
	}
	return b, nil
}
