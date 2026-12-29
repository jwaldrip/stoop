package passes

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/zeebo/blake3"
)

const (
	uploadBridge      = 24 * time.Hour
	maxTrackedBlobs   = 8192
	maxRenewableBlobs = 1024 // eight producers can need at most 8192 renewals
)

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
	Blobs          []byte    `firestore:"blobs"`
	ExpireAt       time.Time `firestore:"expire_at"`
	RetainUntil    time.Time `firestore:"retain_until"`
	ProtectedUntil time.Time `firestore:"protected_until"`
}

func manifestID(proof string, blobs []byte) string {
	h := blake3.New()
	_, _ = h.Write([]byte(proof))
	_, _ = h.Write(blobs)
	return hex.EncodeToString(h.Sum(nil))
}

func (env *Envelope) trackBlobs(raw json.RawMessage, proof, pathset string) map[string]struct{} {
	// Even an older publisher identifies both anchors. In sealed mode
	// these are opaque addresses, not their plaintext counterparts.
	hashes := map[string]struct{}{proof: {}, pathset: {}}
	if raw == nil {
		return hashes
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('[') || !d.More() {
		return nil
	}
	for n := 0; d.More(); n++ {
		var hash string
		if n == maxTrackedBlobs || d.Decode(&hash) != nil || !hashPattern.MatchString(hash) {
			return nil
		}
		hashes[hash] = struct{}{}
	}
	if len(hashes) > maxTrackedBlobs {
		return nil
	}
	env.blobs = make([]byte, 0, 32*len(hashes))
	for _, hash := range slices.Sorted(maps.Keys(hashes)) {
		env.blobs, _ = hex.AppendDecode(env.blobs, []byte(hash)) // validated hex
	}
	env.manifest = manifestID(env.ProofHash, env.blobs)
	return hashes
}

func (env Envelope) saveManifest(tx *firestore.Transaction, ref *firestore.DocumentRef, item storedPass) error {
	protected := env.protected
	if protected.After(*item.RetainUntil) {
		protected = *item.RetainUntil
	}
	return tx.Set(ref.Collection("passes").Doc(env.manifest), storedManifest{
		Blobs: env.blobs, ExpireAt: item.ExpireAt, RetainUntil: *item.RetainUntil, ProtectedUntil: protected,
	})
}

func (h *Handler) retainAll(ctx context.Context, repo string, hashes map[string]struct{}, until time.Time) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan string)
	var workers sync.WaitGroup
	for range min(64, len(hashes)) {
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

type manifestUpdate struct {
	ref     *firestore.DocumentRef
	version time.Time
	renew   bool
}

func (s *Firestore) loadManifests(ctx context.Context, ref *firestore.DocumentRef, item storedPass, until time.Time) ([]manifestUpdate, map[string]struct{}, error) {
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
	updates := make([]manifestUpdate, 0, len(docs))
	target := blobCustomTime(until).Truncate(24 * time.Hour)
	current := blobCustomTime(item.ExpireAt).Truncate(24 * time.Hour)
	for _, doc := range docs {
		if !doc.Exists() {
			return nil, nil, ErrNotFound
		}
		var m storedManifest
		if err := doc.DataTo(&m); err != nil {
			return nil, nil, err
		}
		covered := blobCustomTime(m.ProtectedUntil).Truncate(24 * time.Hour)
		if !m.RetainUntil.Equal(*item.RetainUntil) || !m.ExpireAt.Equal(item.ExpireAt) || covered.Before(current) ||
			len(m.Blobs) == 0 || len(m.Blobs)%32 != 0 || len(m.Blobs) > 32*maxTrackedBlobs ||
			manifestID(proofs[doc.Ref.ID], m.Blobs) != doc.Ref.ID {
			return nil, nil, ErrInvalid
		}
		// Large publications already cover the full ceiling. Never expand
		// their addresses into the per-use work set.
		renew := covered.Before(target)
		updates = append(updates, manifestUpdate{doc.Ref, doc.UpdateTime, renew})
		if renew {
			if len(m.Blobs) > 32*maxRenewableBlobs {
				return nil, nil, ErrInvalid
			}
			for address := range slices.Chunk(m.Blobs, 32) {
				hashes[hex.EncodeToString(address)] = struct{}{}
			}
		}
	}
	return updates, hashes, nil
}

// Use keeps ordinary retention independent of witness registration.
func (s *Firestore) Use(ctx context.Context, repo string, u Usage, retain func(map[string]struct{}, time.Time) error) error {
	var original storedPass
	if u.reuse != nil || u.witness != nil {
		ref := s.key(repo, u.Key).Collection("passes").Doc(u.Signature)
		var err error
		original, err = readUsagePass(ref.Get(ctx))
		if err != nil {
			return err
		}
	}
	if err := s.useRetention(ctx, repo, u, retain); err != nil {
		return err
	}
	if u.witness != nil {
		if err := s.registerEnvironment(ctx, repo, u, original); err != nil {
			return err
		}
	}
	if u.reuse == nil || original.Pass.ProofHash != u.ProofHash ||
		recordedCheckoutForOrigin(original.Pass.Origin, repo, u.reuse.Repository) == nil {
		return nil
	}
	return s.registerReuse(ctx, repo, u, original)
}

// useRetention protects objects outside the retryable transaction. A competing
// publication, rotation, contradiction or expiry must not inherit that work.
func (s *Firestore) useRetention(ctx context.Context, repo string, u Usage, retain func(map[string]struct{}, time.Time) error) error {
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
	manifests, hashes, err := s.loadManifests(ctx, ref, old, until)
	if err != nil {
		return err
	}
	if len(hashes) > 0 {
		if err := retain(hashes, *old.RetainUntil); err != nil {
			return err
		}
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
		for _, manifest := range manifests {
			fields := expiry
			if manifest.renew {
				fields = append(fields, firestore.Update{Path: "protected_until", Value: *old.RetainUntil})
			}
			if err := tx.Update(manifest.ref, fields, firestore.LastUpdateTime(manifest.version)); err != nil {
				return err
			}
		}
		return tx.Update(ref, expiry)
	})
}

func (s *Firestore) registerEnvironment(ctx context.Context, repo string, u Usage, original storedPass) error {
	ref := s.key(repo, u.Key).Collection("passes").Doc(u.Signature)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		current, err := readUsagePass(tx.Get(ref))
		if err != nil {
			return err
		}
		if _, err := u.deadline(current, u.now()); err != nil {
			return err
		}
		if current.Pass != original.Pass || current.Pathset != original.Pathset ||
			current.Content != original.Content || current.Manifest != original.Manifest ||
			(current.RetainUntil == nil) != (original.RetainUntil == nil) ||
			(current.RetainUntil != nil && !current.RetainUntil.Equal(*original.RetainUntil)) {
			return ErrNotFound
		}
		if current.Pass.ProofHash != u.ProofHash {
			return nil
		}
		next, changed, err := addEnvironment(current, u.Environment, *u.witness, repo)
		if err != nil || !changed {
			return err
		}
		return tx.Update(ref, []firestore.Update{{Path: "environments", Value: next}})
	})
}

// registerReuse checks the original winner again inside its own transaction,
// including when no object retention extension was necessary.
func (s *Firestore) registerReuse(ctx context.Context, repo string, u Usage, original storedPass) error {
	ref := s.key(repo, u.Key).Collection("passes").Doc(u.Signature)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		current, err := readUsagePass(tx.Get(ref))
		if err != nil {
			return err
		}
		if _, err := u.deadline(current, u.now()); err != nil {
			return err
		}
		if current.Pass != original.Pass || current.Pathset != original.Pathset ||
			current.Content != original.Content || current.Manifest != original.Manifest ||
			(current.RetainUntil == nil) != (original.RetainUntil == nil) ||
			(current.RetainUntil != nil && !current.RetainUntil.Equal(*original.RetainUntil)) {
			return ErrNotFound
		}
		next, err := mergeReuses(current, *u.reuse, u.ProofHash)
		if err != nil {
			return err
		}
		if !current.ExpireAt.After(u.now()) {
			return ErrNotFound
		}
		return tx.Update(ref, []firestore.Update{{Path: "reuses", Value: next}})
	})
}

func mergeReuses(item storedPass, origin Origin, proof string) ([]Reuse, error) {
	if len(item.Reuses) > 16 {
		return nil, ErrInvalid
	}
	next := make([]Reuse, 0, 16)
	next = append(next, Reuse{Origin: origin, ProofHash: proof})
	for i, prior := range item.Reuses {
		if prior.ProofHash != item.Pass.ProofHash {
			return nil, ErrInvalid
		}
		for _, earlier := range item.Reuses[:i] {
			if sameReuse(prior.Origin, earlier.Origin) {
				return nil, ErrInvalid
			}
		}
		if !sameReuse(prior.Origin, origin) && len(next) < 16 {
			next = append(next, prior)
		}
	}
	return next, nil
}

func sameReuse(a, b Origin) bool {
	return a.RunID == b.RunID && a.RunAttempt == b.RunAttempt && a.JobID == b.JobID
}
