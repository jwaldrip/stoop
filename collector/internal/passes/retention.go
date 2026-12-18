package passes

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/zeebo/blake3"
)

const maxTrackedBlobs = 8192

func idleWindow(d time.Duration) time.Duration {
	if d == 0 {
		return Retention
	}
	return min(d, Retention)
}

// A winner and seven alternates can exceed Firestore's 1 MiB document limit.
// Keep each manifest under its exact pass, using the existing passes group TTL.
// Packing addresses also avoids thousands of array index entries per proof.
type storedManifest struct {
	Blobs       []byte    `firestore:"blobs"`
	ExpireAt    time.Time `firestore:"expire_at"`
	RetainUntil time.Time `firestore:"retain_until"`
}

func manifestID(proof string, blobs []byte) string {
	h := blake3.New()
	_, _ = h.Write([]byte(proof))
	_, _ = h.Write(blobs)
	return hex.EncodeToString(h.Sum(nil))
}

func (env *Envelope) trackBlobs(raw json.RawMessage, proof, pathset string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('[') {
		return false
	}
	var hashes []string
	for d.More() {
		var hash string
		if len(hashes) == maxTrackedBlobs || d.Decode(&hash) != nil || !hashPattern.MatchString(hash) {
			return false
		}
		hashes = append(hashes, hash)
	}
	if len(hashes) == 0 {
		return false
	}
	// Always include the two verified addresses, never their plaintext
	// counterparts in sealed mode. The enclosing decoder checked the JSON.
	hashes = append(hashes, proof, pathset)
	slices.Sort(hashes)
	hashes = slices.Compact(hashes)
	if len(hashes) > maxTrackedBlobs {
		return false
	}
	env.blobs = make([]byte, 0, 32*len(hashes))
	for _, hash := range hashes {
		env.blobs, _ = hex.AppendDecode(env.blobs, []byte(hash)) // validated hex
	}
	env.manifest = manifestID(env.ProofHash, env.blobs)
	return true
}

func (env Envelope) saveManifest(tx *firestore.Transaction, ref *firestore.DocumentRef, item storedPass) error {
	return tx.Set(ref.Collection("passes").Doc(env.manifest), storedManifest{
		Blobs: env.blobs, ExpireAt: item.ExpireAt, RetainUntil: *item.RetainUntil,
	})
}

func (h *Handler) retainAll(ctx context.Context, repo string, hashes map[string]struct{}, until time.Time) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan string)
	var workers sync.WaitGroup
	for range min(8, len(hashes)) {
		workers.Go(func() {
			for hash := range jobs {
				exists, err := h.Blobs.Retain(ctx, repo, hash, until)
				if err != nil {
					cancel(err)
					return
				}
				if !exists {
					cancel(ErrNotFound)
					return
				}
			}
		})
	}
feed:
	for hash := range hashes {
		select {
		case jobs <- hash:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	workers.Wait()
	return context.Cause(ctx)
}

func readUsagePass(doc *firestore.DocumentSnapshot, err error) (storedPass, error) {
	var item storedPass
	if notFound(err) {
		return item, ErrNotFound
	}
	if err != nil {
		return item, err
	}
	data := doc.Data()
	veto, err := storedVetoOnly(data)
	if err != nil {
		return item, err
	}
	if veto {
		return item, ErrNotFound
	}
	if err := requireStoredFields(data); err != nil {
		return item, err
	}
	err = doc.DataTo(&item)
	return item, err
}

// An untracked producer makes the whole set ineligible: extending only the
// winner could leave another proof advertised after its files disappeared.
func (u Usage) deadline(item storedPass, now time.Time) (time.Time, error) {
	if !item.ExpireAt.After(now) {
		return time.Time{}, ErrNotFound
	}
	if _, err := candidateFromStored(u.Signature, item); err != nil {
		return time.Time{}, err
	}
	if item.Pass.ContestedBy != nil {
		return time.Time{}, ErrConflict
	}
	matched := item.Pass.ProofHash == u.ProofHash
	tracked := item.Manifest != ""
	for _, producer := range item.Producers {
		matched = matched || producer.ProofHash == u.ProofHash
		tracked = tracked && producer.Manifest != ""
	}
	if !matched {
		return time.Time{}, ErrNotFound
	}
	if item.RetainUntil == nil || !tracked {
		return item.ExpireAt, nil
	}
	until := now.Add(u.idle)
	if item.RetainUntil.Before(until) {
		until = *item.RetainUntil
	}
	return until, nil
}

func (s *Firestore) loadManifests(ctx context.Context, ref *firestore.DocumentRef, item storedPass) ([]*firestore.DocumentSnapshot, map[string]struct{}, error) {
	proofs := map[string]string{item.Manifest: item.Pass.ProofHash}
	for _, producer := range item.Producers {
		if prior, ok := proofs[producer.Manifest]; ok && prior != producer.ProofHash {
			return nil, nil, ErrInvalid
		}
		proofs[producer.Manifest] = producer.ProofHash
	}
	refs := make([]*firestore.DocumentRef, 0, len(proofs))
	for id := range proofs {
		if !hashPattern.MatchString(id) {
			return nil, nil, ErrInvalid
		}
		refs = append(refs, ref.Collection("passes").Doc(id))
	}
	docs, err := s.Client.GetAll(ctx, refs)
	if err != nil {
		return nil, nil, err
	}
	hashes := make(map[string]struct{})
	for _, doc := range docs {
		if !doc.Exists() {
			return nil, nil, ErrNotFound
		}
		var m storedManifest
		if err := doc.DataTo(&m); err != nil {
			return nil, nil, err
		}
		if !m.RetainUntil.Equal(*item.RetainUntil) || m.ExpireAt.Before(item.ExpireAt) ||
			len(m.Blobs) == 0 || len(m.Blobs)%32 != 0 || len(m.Blobs) > 32*maxTrackedBlobs ||
			manifestID(proofs[doc.Ref.ID], m.Blobs) != doc.Ref.ID {
			return nil, nil, ErrInvalid
		}
		for address := range slices.Chunk(m.Blobs, 32) {
			hashes[hex.EncodeToString(address)] = struct{}{}
		}
	}
	return docs, hashes, nil
}

// Use protects objects outside the retryable transaction. A competing
// publication, rotation, contradiction or expiry must not inherit that work.
func (s *Firestore) Use(ctx context.Context, repo string, u Usage, retain func(map[string]struct{}, time.Time) error) error {
	key := s.key(repo, u.Key)
	ref := key.Collection("passes").Doc(u.Signature)
	old, err := readUsagePass(ref.Get(ctx))
	if err != nil {
		return err
	}
	until, err := u.deadline(old, u.now())
	if err != nil || !until.After(old.ExpireAt) {
		return err
	}
	docs, hashes, err := s.loadManifests(ctx, ref, old)
	if err != nil {
		return err
	}
	if err := retain(hashes, until); err != nil {
		return err
	}
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		current, err := readUsagePass(tx.Get(ref))
		if err != nil {
			return err
		}
		now := u.now()
		if _, err := u.deadline(current, now); err != nil {
			return err
		}
		if current.RetainUntil == nil || !current.RetainUntil.Equal(*old.RetainUntil) || current.Pass != old.Pass ||
			current.Manifest != old.Manifest || current.Pathset != old.Pathset || current.Content != old.Content || !slices.Equal(current.Producers, old.Producers) {
			return ErrNotFound
		}
		if !until.After(current.ExpireAt) {
			return nil
		}
		pathset := Pathset{ID: current.Pathset, BlobHash: current.Pathset[3:]}
		if err := keepPathset(tx, key, pathset, now, until); err != nil {
			return err
		}
		if !current.ExpireAt.After(u.now()) {
			return ErrNotFound
		}
		expiry := []firestore.Update{{Path: "expire_at", Value: until}}
		for _, doc := range docs {
			if err := tx.Update(doc.Ref, expiry, firestore.LastUpdateTime(doc.UpdateTime)); err != nil {
				return err
			}
		}
		return tx.Update(ref, expiry)
	})
}
