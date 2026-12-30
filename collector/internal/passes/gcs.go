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
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iamcredentials/v1"
)

// GCS uses separate repository-specific staging and verified object prefixes.
type GCS struct {
	Client         *storage.Client
	Bucket         string
	Sealed         bool
	Idle           time.Duration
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

// The bucket deletes after eight UTC date boundaries. Backdate by seven
// days so eligibility starts the day after expiry. Near midnight leave room
// for publication, which accepts a creation time ten minutes either way.
func blobCustomTime(until time.Time) time.Time {
	at := until.UTC().Add(-Retention)
	if midnight := at.Add(20 * time.Minute).Truncate(24 * time.Hour); midnight.After(at) {
		return midnight
	}
	return at
}

// Retain advances the verified object's lifecycle date without touching its
// contents. A new generation or another pass's renewal invalidates the patch.
// A tenant with a maximum age keeps no object past it, whatever until asks.
func (g *GCS) Retain(ctx context.Context, repo, hash string, until time.Time) (bool, error) {
	obj := g.object(g.blobName(repo, hash))
	for attempt := 0; ; attempt++ {
		attrs, err := obj.Attrs(ctx)
		charge(ctx, Tally{Operations: objectReadUnits})
		var target time.Time
		if err == nil {
			target = blobCustomTime(keptUntil(ctx, attrs.Created, until))
		}
		if err == nil && attrs.CustomTime.Before(target.Truncate(24*time.Hour)) {
			// A zero value would silently omit the corresponding precondition.
			if attrs.Generation == 0 || attrs.Metageneration == 0 {
				return false, errors.New("missing verified object generation")
			}
			pinned := obj.If(storage.Conditions{GenerationMatch: attrs.Generation, MetagenerationMatch: attrs.Metageneration})
			_, err = pinned.Update(ctx, storage.ObjectAttrsToUpdate{CustomTime: target})
			charge(ctx, Tally{Operations: objectChangeUnits})
			var apiErr *googleapi.Error
			if attempt < 2 && errors.As(err, &apiErr) && apiErr.Code == http.StatusPreconditionFailed {
				continue // Re-read the winner before deciding whether to patch again.
			}
			if err == nil {
				moved := map[string]int64{deleteDate(attrs.CustomTime): -attrs.Size}
				moved[deleteDate(target)] += attrs.Size
				charge(ctx, Tally{Stored: moved})
			}
		}
		if errors.Is(err, storage.ErrObjectNotExist) {
			return false, nil
		}
		return err == nil, err
	}
}

// keptUntil is until, or the end of the tenant's maximum age for an object
// created at created.
func keptUntil(ctx context.Context, created, until time.Time) time.Time {
	if t := termsFrom(ctx); t != nil && t.limits.MaxAgeDays > 0 && !created.IsZero() {
		if last := created.AddDate(0, 0, t.limits.MaxAgeDays); last.Before(until) {
			return last
		}
	}
	return until
}

// deleteDate is the last date the bucket surely keeps a verified object with
// this custom time.
func deleteDate(customTime time.Time) string {
	return customTime.UTC().Add(Retention + 24*time.Hour).Format(time.DateOnly)
}

func (g *GCS) Missing(ctx context.Context, repo, hash string, reservation UploadReservation) (SignedURL, error) {
	exists, err := g.Retain(ctx, repo, hash, g.clock().Add(uploadBridge))
	if err != nil {
		return SignedURL{}, err
	}
	if exists {
		return SignedURL{Exists: true, Headers: map[string]string{}}, nil
	}
	charge(ctx, Tally{Operations: objectChangeUnits}) // The caller's upload.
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
	now := g.clock()
	// Only a new copy earns the idle window here. Bridge an existing
	// generation until the publisher commits a pass that needs it. It was
	// verified when it was created, so finalizing it again reads nothing.
	bridge := now.Add(uploadBridge)
	if exists, err := g.Retain(ctx, repo, hash, bridge); err != nil || exists {
		return err
	}
	afterRace := func(original error) error {
		if exists, err := g.Retain(ctx, repo, hash, bridge); err != nil || exists {
			return err
		}
		return original
	}
	stage := g.object(g.stageName(repo, hash, reservation.UploadID))
	attrs, err := stage.Attrs(ctx)
	charge(ctx, Tally{Operations: objectReadUnits})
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
	charge(ctx, Tally{Operations: objectReadUnits})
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
	final := g.object(g.blobName(repo, hash))
	copyOp := final.If(storage.Conditions{DoesNotExist: true}).CopierFrom(pinned)
	copyOp.CustomTime = blobCustomTime(keptUntil(ctx, now, now.Add(idleWindow(g.Idle))))
	copyOp.ContentType = "application/octet-stream"
	copyOp.ContentDisposition = "attachment"
	copyOp.CacheControl = "private, no-store, no-transform"
	_, err = copyOp.Run(ctx)
	charge(ctx, Tally{Operations: objectChangeUnits})
	if err != nil {
		return afterRace(err)
	}
	// Keep the staging generation occupied until lifecycle deletion: deleting
	// it while the signed URL is valid would permit a replayed create. The
	// bucket deletes it a day after its creation.
	stored := map[string]int64{deleteDate(copyOp.CustomTime): reservation.Size}
	stored[now.UTC().AddDate(0, 0, 1).Format(time.DateOnly)] += reservation.Size
	charge(ctx, Tally{Stored: stored})
	return nil
}

// pooledReadLife bounds how long a pooled tenant may replay one signed read,
// which is charged once.
const pooledReadLife = time.Minute

func (g *GCS) Get(ctx context.Context, repo, hash string) (SignedURL, error) {
	name := g.blobName(repo, hash)
	attrs, err := g.object(name).Attrs(ctx)
	charge(ctx, Tally{Operations: objectReadUnits})
	if errors.Is(err, storage.ErrObjectNotExist) {
		return SignedURL{}, ErrNotFound
	}
	if err != nil {
		return SignedURL{}, err
	}
	if !chargeDownload(ctx, attrs.Size) {
		return SignedURL{}, ErrQuota
	}
	charge(ctx, Tally{Operations: objectReadUnits}) // The caller's read.
	life := 5 * time.Minute
	if t := termsFrom(ctx); t != nil && t.pooled {
		life = pooledReadLife
	}
	return g.signed(ctx, http.MethodGet, name, 0, g.clock().Add(life))
}

func (g *GCS) Read(ctx context.Context, repo, hash string, max int64) ([]byte, error) {
	if g.Sealed {
		return nil, ErrInvalid
	}
	reader, err := g.object(g.blobName(repo, hash)).ReadCompressed(true).NewReader(ctx)
	charge(ctx, Tally{Operations: objectReadUnits})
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
