package passes

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"strconv"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type (
	Firestore struct {
		Client            *firestore.Client
		RequestsPerSecond int        // Zero disables both request and use buckets.
		Open              *OpenTerms // Set when unlisted tenants are admitted.
	}
	storedPathset struct {
		Pathset  Pathset   `firestore:"pathset"`
		ExpireAt time.Time `firestore:"expire_at"`
	}
)

type storedPass struct {
	Pass         Pass                 `firestore:"pass"`
	Pathset      string               `firestore:"pathset"`
	Content      string               `firestore:"content"`
	DurationMS   *int64               `firestore:"duration_ms"`
	ExpireAt     time.Time            `firestore:"expire_at"`
	RetainUntil  *time.Time           `firestore:"retain_until,omitempty"`
	Manifest     string               `firestore:"manifest,omitempty"`
	LogVerified  *bool                `firestore:"log_verified,omitempty"`
	Producers    []Producer           `firestore:"producers,omitempty"`
	Reuses       []Reuse              `firestore:"reuses,omitempty"`
	Environments []EnvironmentWitness `firestore:"environments,omitempty"`
}

// A veto occupies the same document as the eventual pass so Firestore retries
// concurrent publish and contradict transactions against the same version.
type storedVeto struct {
	VetoOnly    bool      `firestore:"veto_only"`
	ContestedBy Origin    `firestore:"contested_by"`
	ExpireAt    time.Time `firestore:"expire_at"`
}
type quota struct {
	Days map[string]int64 `firestore:"days"`
}

func (s *Firestore) repo(repo string) *firestore.DocumentRef {
	return s.Client.Collection("repos").Doc(repo)
}

func (s *Firestore) key(repo, key string) *firestore.DocumentRef {
	return s.repo(repo).Collection("keys").Doc(key)
}

func (s *Firestore) Allow(ctx context.Context, repo string, now time.Time) (bool, error) {
	_, ok, err := s.reserveRate(ctx, repo, now, 1, 0, nil)
	return ok, err
}

// AllowUse cannot spend tokens needed by reads, publications or vetoes.
func (s *Firestore) AllowUse(ctx context.Context, repo string, now time.Time) (bool, error) {
	_, ok, err := s.take(ctx, repo, "use_rate", now, 1, 0, nil)
	return ok, err
}

func (s *Firestore) reserveRate(ctx context.Context, repo string, now time.Time, units int, limit time.Duration, claim func() bool) (time.Time, bool, error) {
	return s.take(ctx, repo, "rate", now, units, limit, claim)
}

// A future Last with zero tokens reserves all refills through Last. Older
// revisions already treat this state as empty and cannot spend those slots.
func (s *Firestore) take(ctx context.Context, repo, bucketID string, now time.Time, units int, limit time.Duration, claim func() bool) (time.Time, bool, error) {
	rate := s.RequestsPerSecond
	open := s.Open.covers(repo)
	if open {
		rate = openRequestsPerSecond
		if s.Open.RequestsPerSecond != 0 {
			rate = s.Open.RequestsPerSecond
		}
	}
	if bucketID == "use_rate" && !open && rate != 0 {
		rate = 10
	}
	burst := 60.0
	if t := termsFrom(ctx); t != nil {
		if t.limits.RequestsPerSecond > 0 {
			rate = t.limits.RequestsPerSecond
		}
		if t.limits.Burst > 0 {
			burst = float64(t.limits.Burst)
		}
	}
	if rate == 0 {
		return now, true, nil
	}
	cost := float64(units)
	// Keep fractional nanoseconds until scheduling. Truncating the
	// interval for rates such as 30/s would grant the next token early.
	interval := float64(time.Second) / float64(rate)
	ref := s.repo(repo).Collection("quota").Doc(bucketID)
	type bucket struct {
		Tokens float64   `firestore:"tokens"`
		Last   time.Time `firestore:"last"`
	}
	var start time.Time
	var allowed bool
	err := s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		// Only the transaction attempt that commits can grant admission.
		start, allowed = now, false
		snap, err := tx.Get(ref)
		b := bucket{Tokens: burst, Last: now}
		if err != nil && !notFound(err) {
			return err
		}
		if err == nil {
			if err := snap.DataTo(&b); err != nil {
				return err
			}
			if !(b.Tokens >= 0) || b.Last.IsZero() {
				return ErrInvalid
			}
			b.Tokens = min(burst, b.Tokens) // A lowered plan burst.
			if elapsed := now.Sub(b.Last); elapsed > 0 {
				b.Tokens = min(burst, b.Tokens+float64(elapsed)/interval)
				b.Last = now
			}
		}
		if b.Tokens >= cost {
			b.Tokens -= cost
		} else {
			if limit <= 0 {
				return nil
			}
			// Firestore timestamps have microsecond precision. Never round
			// down a partial refill and let another request spend it early.
			next := b.Last.Add(time.Duration(math.Ceil((cost - b.Tokens) * interval)))
			next = next.Add(time.Microsecond - 1).Truncate(time.Microsecond)
			if next.Sub(now) > limit || (claim != nil && !claim()) {
				return nil
			}
			start, b = next, bucket{Last: next}
		}
		allowed = true
		return tx.Set(ref, b)
	})
	return start, allowed && err == nil, err
}

func (s *Firestore) Pathsets(ctx context.Context, repo, key, cursor string, now time.Time) (PathsetPage, error) {
	query := s.key(repo, key).Collection("pathsets").OrderBy(firestore.DocumentID, firestore.Asc).Limit(17)
	if cursor != "" {
		query = query.StartAfter(cursor)
	}
	it := query.Documents(ctx)
	defer it.Stop()
	page := PathsetPage{Pathsets: make([]Pathset, 0, 16)}
	last := ""
	for count := 0; ; count++ {
		doc, err := it.Next()
		if err == iterator.Done {
			return page, nil
		}
		if err != nil {
			return PathsetPage{}, err
		}
		if count == 16 {
			page.NextCursor = &last
			return page, nil
		}
		last = doc.Ref.ID
		var item storedPathset
		if err := doc.DataTo(&item); err != nil {
			return PathsetPage{}, err
		}
		if item.ExpireAt.After(now) {
			page.Pathsets = append(page.Pathsets, item.Pathset)
		}
	}
}

// Candidates scans by document ID without requiring receiver-derived hashes.
// Expired records still advance the cursor until Firestore's TTL removes them.
func (s *Firestore) Candidates(ctx context.Context, repo, key, cursor string, now time.Time) (CandidatePage, error) {
	return s.candidates(ctx, repo, key, cursor, "", now)
}

func (s *Firestore) CandidatesEnvironment(ctx context.Context, repo, key, cursor, environment string, now time.Time) (CandidatePage, error) {
	return s.candidates(ctx, repo, key, cursor, environment, now)
}

func (s *Firestore) candidates(ctx context.Context, repo, key, cursor, environment string, now time.Time) (CandidatePage, error) {
	pageSize := 16
	if environment != "" {
		pageSize = 64
	}
	// A filtered page reads at most 64 documents. A full page conservatively
	// returns a cursor even when the next page happens to be empty.
	limit := pageSize + 1
	if environment != "" {
		limit = pageSize
	}
	query := s.key(repo, key).Collection("passes").OrderBy(firestore.DocumentID, firestore.Asc).Limit(limit)
	if cursor != "" {
		query = query.StartAfter(cursor)
	}
	it := query.Documents(ctx)
	defer it.Stop()
	page := CandidatePage{Candidates: make([]Candidate, 0, pageSize)}
	last := ""
	for count := 0; ; count++ {
		doc, err := it.Next()
		if err == iterator.Done {
			if environment != "" && count == pageSize {
				page.NextCursor = &last
			}
			return page, nil
		}
		if err != nil {
			return CandidatePage{}, err
		}
		if count == pageSize {
			page.NextCursor = &last
			return page, nil
		}
		last = doc.Ref.ID
		veto, err := storedVetoOnly(doc.Data())
		if err != nil {
			return CandidatePage{}, err
		}
		if veto {
			if !sigPattern.MatchString(doc.Ref.ID) {
				return CandidatePage{}, ErrInvalid
			}
			continue
		}
		var item storedPass
		if err := doc.DataTo(&item); err != nil {
			return CandidatePage{}, err
		}
		if err := requireStoredFields(doc.Data()); err != nil {
			return CandidatePage{}, err
		}
		if !item.ExpireAt.After(now) {
			continue
		}
		candidate, err := candidateFromStored(last, item)
		if err != nil {
			return CandidatePage{}, err
		}
		if environment != "" {
			if replayCheckoutForOrigin(item.Pass.Origin, repo) == nil {
				continue
			}
			for _, witness := range item.Environments {
				if witness.ID == environment {
					checkout := replayCheckoutForOrigin(witness.Origin, repo)
					if checkout == nil {
						return CandidatePage{}, ErrInvalid
					}
					candidate.Witness = &WitnessResponse{RunID: witness.Origin.RunID, RunAttempt: witness.Origin.RunAttempt, SHA: checkout.SHA, JobID: checkout.JobID}
					break
				}
			}
			if candidate.Witness == nil {
				continue
			}
			candidate.Producers, candidate.Reuses = nil, nil
		}
		page.Candidates = append(page.Candidates, candidate)
		if environment != "" && len(page.Candidates) == 16 {
			page.NextCursor = &last
			return page, nil
		}
	}
}

func candidateFromStored(signature string, item storedPass) (Candidate, error) {
	if !sigPattern.MatchString(signature) || item.Pass.Signature != signature ||
		!hashPattern.MatchString(item.Pass.ProofHash) || !pathsetPattern.MatchString(item.Pathset) ||
		!contentPattern.MatchString(item.Content) || item.Pass.Origin.RunID == "" || item.Pass.Origin.RunAttempt <= 0 ||
		(item.Pass.ContestedBy != nil && (item.Pass.ContestedBy.RunID == "" || item.Pass.ContestedBy.RunAttempt <= 0)) ||
		!validProducers(item) || !validReuses(item) {
		return Candidate{}, ErrInvalid
	}
	return Candidate{
		Pass:      item.Pass,
		Pathset:   Pathset{ID: item.Pathset, BlobHash: item.Pathset[3:]},
		Content:   item.Content,
		Producers: item.Producers,
		Reuses:    item.Reuses,
	}, nil
}

func validReuses(item storedPass) bool {
	if len(item.Reuses) > 16 {
		return false
	}
	for i, reuse := range item.Reuses {
		if reuse.ProofHash != item.Pass.ProofHash || reuse.Origin.RunID == "" ||
			reuse.Origin.RunAttempt <= 0 || reuse.Origin.JobID == "" {
			return false
		}
		for _, prior := range item.Reuses[:i] {
			if sameReuse(prior.Origin, reuse.Origin) {
				return false
			}
		}
	}
	return true
}

func sameProducer(a, b Producer) bool {
	return a.ProofHash == b.ProofHash && a.Origin.RunID == b.Origin.RunID && a.Origin.RunAttempt == b.Origin.RunAttempt
}

func validProducers(item storedPass) bool {
	if len(item.Producers) > 7 {
		return false
	}
	primary := Producer{Origin: item.Pass.Origin, ProofHash: item.Pass.ProofHash}
	for i, producer := range item.Producers {
		if producer.Origin.RunID == "" || producer.Origin.RunAttempt <= 0 || !hashPattern.MatchString(producer.ProofHash) || sameProducer(producer, primary) {
			return false
		}
		for _, prior := range item.Producers[:i] {
			if sameProducer(producer, prior) {
				return false
			}
		}
	}
	return true
}

// mergeProducers leaves the first winner and its expiration untouched.
func mergeProducers(old storedPass, env Envelope, origin Origin) ([]Producer, bool, error) {
	if !validProducers(old) {
		return nil, false, ErrInvalid
	}
	if old.Pass.ContestedBy != nil || old.Pathset != env.Pathset.ID || old.Content != env.Content {
		return nil, false, nil
	}
	next := Producer{Origin: origin, ProofHash: env.ProofHash, Manifest: env.manifest}
	if sameProducer(next, Producer{Origin: old.Pass.Origin, ProofHash: old.Pass.ProofHash}) {
		return nil, false, nil
	}
	for _, prior := range old.Producers {
		if sameProducer(next, prior) {
			return nil, false, nil
		}
	}
	producers := make([]Producer, 1, 7)
	producers[0] = next
	for _, prior := range old.Producers {
		if len(producers) == 7 {
			break
		}
		producers = append(producers, prior)
	}
	return producers, true, nil
}

func (s *Firestore) Find(ctx context.Context, repo, key string, probes []Probe, now time.Time) ([]Pass, error) {
	out := make([]Pass, 0)
	seenPass := make(map[string]bool)
	seenProbe := make(map[Probe]bool)
	for _, probe := range probes {
		if seenProbe[probe] {
			continue
		}
		seenProbe[probe] = true
		it := s.key(repo, key).Collection("passes").
			Where("content", "==", probe.Content).
			Where("pathset", "==", probe.Pathset).
			Where("expire_at", ">", now).
			OrderBy("expire_at", firestore.Desc).Limit(257).Documents(ctx)
		for {
			doc, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				it.Stop()
				return nil, err
			}
			var item storedPass
			if err = doc.DataTo(&item); err != nil {
				it.Stop()
				return nil, err
			}
			if err = requireStoredFields(doc.Data()); err != nil {
				it.Stop()
				return nil, err
			}
			if seenPass[item.Pass.Signature] {
				continue
			}
			if len(out) >= 256 {
				it.Stop()
				return nil, ErrCandidateLimit
			}
			seenPass[item.Pass.Signature] = true
			out = append(out, item.Pass)
		}
		it.Stop()
	}
	return out, nil
}

// storedVetoOnly recognizes only the complete reserved row shape. A damaged
// pass must never be mistaken for an absent candidate.
func storedVetoOnly(data map[string]interface{}) (bool, error) {
	marker, exists := data["veto_only"]
	if !exists {
		return false, nil
	}
	if marker != true || len(data) != 3 {
		return false, ErrInvalid
	}
	expiry, ok := data["expire_at"].(time.Time)
	if !ok || expiry.IsZero() {
		return false, ErrInvalid
	}
	origin, ok := data["contested_by"].(map[string]interface{})
	if !ok {
		return false, ErrInvalid
	}
	run, ok := origin["run_id"].(string)
	if !ok || run == "" {
		return false, ErrInvalid
	}
	attempt, ok := origin["run_attempt"].(int64)
	if !ok || attempt <= 0 {
		return false, ErrInvalid
	}
	return true, nil
}

// requireStoredFields refuses a pass row whose expiry or contest field is absent. DataTo leaves an absent field at its Go zero value, so
// a veto missing expire_at would read as expired and drop out, and a row missing pass.contested_by would read as explicitly uncontested.
// Publish always writes both (contested_by as null, inside the pass map), so an absent one means the row was damaged or written by
// something else.
func requireStoredFields(data map[string]interface{}) error {
	expires, ok := data["expire_at"].(time.Time)
	if !ok || expires.IsZero() {
		return ErrInvalid
	}
	if raw, exists := data["retain_until"]; exists {
		if ceiling, ok := raw.(time.Time); !ok || ceiling.Before(expires) {
			return ErrInvalid
		}
	}
	pass, ok := data["pass"].(map[string]interface{})
	if !ok {
		return ErrInvalid
	}
	if _, ok := pass["contested_by"]; !ok {
		return ErrInvalid
	}
	return nil
}

func notFound(err error) bool { return status.Code(err) == codes.NotFound }

// A duplicate can add a sealed producer or repair a verified legacy log. Only
// an accepted proof gets a manifest; neither operation resets the deadline.
func publishDuplicateUpdates(old storedPass, env Envelope, origin Origin, duration *int64) ([]firestore.Update, bool, error) {
	updates := []firestore.Update{{Path: "duration_ms", Value: duration}}
	// A duplicate can come from a revision with a shorter idle window.
	// Its files must cover the current pass before we advertise them.
	if env.protected.Before(old.ExpireAt) {
		return updates, false, nil
	}
	if old.RetainUntil == nil {
		env.manifest = ""
	}
	if env.sealed {
		producers, changed, err := mergeProducers(old, env, origin)
		if err != nil {
			return nil, false, err
		}
		if !changed {
			return updates, false, nil
		}
		updates = append(updates, firestore.Update{Path: "producers", Value: producers})
		// Multiple runs can share one manifest. Replacing it would lose
		// protection already recorded by an earlier skip.
		for _, prior := range old.Producers {
			if prior.Manifest == env.manifest {
				return updates, false, nil
			}
		}
		return updates, env.manifest != "" && env.manifest != old.Manifest, nil
	}
	if env.RepairLogless && env.logConfirmed && old.LogVerified == nil && old.Pass.ContestedBy == nil &&
		old.Pathset == env.Pathset.ID && old.Content == env.Content {
		updates = append(updates,
			firestore.Update{Path: "pass.proof_hash", Value: env.ProofHash},
			firestore.Update{Path: "pass.origin", Value: origin},
			firestore.Update{Path: "reuses", Value: firestore.Delete},
			firestore.Update{Path: "environments", Value: firestore.Delete},
			firestore.Update{Path: "log_verified", Value: true})
		if old.Manifest != env.manifest {
			updates = append(updates, firestore.Update{Path: "manifest", Value: env.manifest})
		}
		return updates, env.manifest != "" && env.manifest != old.Manifest, nil
	}
	return updates, false, nil
}

// The same pathset can serve several signatures with different deadlines.
func keepPathset(tx *firestore.Transaction, key *firestore.DocumentRef, pathset Pathset, now, until time.Time) error {
	ref := key.Collection("pathsets").Doc(pathset.ID)
	doc, err := tx.Get(ref)
	if err == nil {
		var old storedPathset
		if err := doc.DataTo(&old); err != nil {
			return err
		}
		if old.ExpireAt.After(now) && old.Pathset != pathset {
			return ErrConflict
		}
		if !old.ExpireAt.Before(until) {
			return nil
		}
	} else if !notFound(err) {
		return err
	}
	return tx.Set(ref, storedPathset{Pathset: pathset, ExpireAt: until})
}

// addEnvironment retains the first witness for an ID without extending its lifetime.
func addEnvironment(item storedPass, id string, origin Origin, repo string) ([]EnvironmentWitness, bool, error) {
	if len(item.Environments) > 16 {
		return nil, false, ErrInvalid
	}
	seen := make(map[string]bool, len(item.Environments))
	for _, prior := range item.Environments {
		if !environmentPattern.MatchString(prior.ID) || seen[prior.ID] || replayCheckoutForOrigin(prior.Origin, repo) == nil {
			return nil, false, ErrInvalid
		}
		seen[prior.ID] = true
	}
	// Both the witnessing job and the pass's producer must be this repository's.
	if id == "" || item.Pass.ContestedBy != nil || replayCheckoutForOrigin(origin, repo) == nil ||
		replayCheckoutForOrigin(item.Pass.Origin, repo) == nil || seen[id] {
		return item.Environments, false, nil
	}
	next := make([]EnvironmentWitness, 0, 16)
	next = append(next, EnvironmentWitness{ID: id, Origin: origin})
	for _, prior := range item.Environments {
		if len(next) == 16 {
			break
		}
		next = append(next, prior)
	}
	return next, true, nil
}

func (s *Firestore) Publish(ctx context.Context, repo string, env Envelope, origin Origin, now time.Time) error {
	var duration *int64
	if env.DurationMS != nil {
		value := int64(*env.DurationMS)
		duration = &value
	}
	key := s.key(repo, env.Key)
	passRef := key.Collection("passes").Doc(env.Signature)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		passSnap, passErr := tx.Get(passRef)
		if passErr != nil && !notFound(passErr) {
			return passErr
		}
		ceiling := now.Add(Retention)
		var contestedBy *Origin
		if passErr == nil {
			veto, err := storedVetoOnly(passSnap.Data())
			if err != nil {
				return err
			}
			if veto {
				var old storedVeto
				if err := passSnap.DataTo(&old); err != nil {
					return err
				}
				if old.ExpireAt.After(now) {
					contestedBy = &old.ContestedBy
					if old.ExpireAt.After(ceiling) {
						ceiling = old.ExpireAt
					}
				}
			} else {
				if err := requireStoredFields(passSnap.Data()); err != nil {
					return err
				}
				var old storedPass
				if err := passSnap.DataTo(&old); err != nil {
					return err
				}
				if old.ExpireAt.After(now) {
					updates, attach, err := publishDuplicateUpdates(old, env, origin, duration)
					if err != nil {
						return err
					}
					if env.sealed && old.Pass.ProofHash == env.ProofHash && old.Pathset == env.Pathset.ID && old.Content == env.Content {
						next, changed, err := addEnvironment(old, env.Environment, origin, repo)
						if err != nil {
							return err
						}
						if changed {
							updates = append(updates, firestore.Update{Path: "environments", Value: next})
						}
					}
					if attach {
						if err := env.saveManifest(tx, passRef, old); err != nil {
							return err
						}
					}
					return tx.Update(passRef, updates)
				}
			}
		}
		item := storedPass{
			Pass:    Pass{Signature: env.Signature, ProofHash: env.ProofHash, Origin: origin, ContestedBy: contestedBy},
			Pathset: env.Pathset.ID, Content: env.Content, DurationMS: duration, LogVerified: &env.logConfirmed,
			ExpireAt: now.Add(idleWindow(env.idle)), RetainUntil: &ceiling, Manifest: env.manifest,
		}
		if env.sealed {
			var err error
			item.Environments, _, err = addEnvironment(item, env.Environment, origin, repo)
			if err != nil {
				return err
			}
		}
		if contestedBy != nil {
			item.ExpireAt = ceiling
			item.Manifest = ""
		}
		if err := keepPathset(tx, key, env.Pathset, now, item.ExpireAt); err != nil {
			return err
		}
		if item.Manifest != "" {
			if err := env.saveManifest(tx, passRef, item); err != nil {
				return err
			}
		}
		return tx.Set(passRef, item)
	})
}

func (s *Firestore) Contradict(ctx context.Context, repo, key, signature string, origin Origin, now time.Time) error {
	ref := s.key(repo, key).Collection("passes").Doc(signature)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		doc, err := tx.Get(ref)
		if notFound(err) {
			return tx.Set(ref, storedVeto{VetoOnly: true, ContestedBy: origin, ExpireAt: now.Add(Retention)})
		}
		if err != nil {
			return err
		}
		veto, err := storedVetoOnly(doc.Data())
		if err != nil {
			return err
		}
		if veto {
			var item storedVeto
			if err := doc.DataTo(&item); err != nil {
				return err
			}
			if item.ExpireAt.After(now) {
				if item.ExpireAt.Before(now.Add(Retention)) {
					return tx.Update(ref, []firestore.Update{{Path: "expire_at", Value: now.Add(Retention)}})
				}
				return nil
			}
			return tx.Set(ref, storedVeto{VetoOnly: true, ContestedBy: origin, ExpireAt: now.Add(Retention)})
		}
		if err := requireStoredFields(doc.Data()); err != nil {
			return err
		}
		var item storedPass
		if err = doc.DataTo(&item); err != nil {
			return err
		}
		if !item.ExpireAt.After(now) {
			return tx.Set(ref, storedVeto{VetoOnly: true, ContestedBy: origin, ExpireAt: now.Add(Retention)})
		}
		// A veto must survive through the original freshness limit even
		// though a contested pass can never be refreshed by a skip.
		var updates []firestore.Update
		if item.Pass.ContestedBy == nil {
			updates = append(updates, firestore.Update{Path: "pass.contested_by", Value: origin})
		}
		if item.RetainUntil != nil && item.RetainUntil.After(item.ExpireAt) {
			if !pathsetPattern.MatchString(item.Pathset) {
				return ErrInvalid
			}
			pathset := Pathset{ID: item.Pathset, BlobHash: item.Pathset[3:]}
			if err := keepPathset(tx, s.key(repo, key), pathset, now, *item.RetainUntil); err != nil {
				return err
			}
			updates = append(updates, firestore.Update{Path: "expire_at", Value: *item.RetainUntil})
		}
		if len(updates) == 0 {
			return nil
		}
		return tx.Update(ref, updates)
	})
}

func reservationCharge(size int64) int64 {
	if size < 64<<10 {
		return 64 << 10
	}
	return size
}

func (s *Firestore) Reserve(ctx context.Context, repo, hash string, size int64, limit *int64, now time.Time) (UploadReservation, error) {
	if size < 0 || size > MaxBlobSize || (limit != nil && *limit <= 0) {
		return UploadReservation{}, ErrInvalid
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return UploadReservation{}, err
	}
	created := UploadReservation{
		Size: size, UploadID: hex.EncodeToString(random[:]),
		SignedUntil: now.Add(5 * time.Minute), ExpireAt: now.Add(24 * time.Hour),
	}
	var result UploadReservation
	base := s.repo(repo)
	reservationRef := base.Collection("reservations").Doc(hash)
	err := s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		reserved, err := tx.Get(reservationRef)
		if err != nil && !notFound(err) {
			return err
		}
		if err == nil {
			var old UploadReservation
			if err := reserved.DataTo(&old); err != nil {
				return err
			}
			if old.SignedUntil.After(now) {
				if old.Size != size {
					return ErrConflict
				}
				result = old
				return nil
			}
		}
		// Firestore requires every read before the first write.
		charges := make(map[*firestore.DocumentRef]quota, 2)
		charge := func(ref *firestore.DocumentRef, limit, dates int64) error {
			next, err := chargeUpload(tx, ref, size, limit, dates, now)
			charges[ref] = next
			return err
		}
		if limit != nil {
			if err := charge(base.Collection("quota").Doc("uploads"), *limit, 10); err != nil {
				return err
			}
		}
		if t := termsFrom(ctx); s.Open.covers(repo) && (t == nil || t.pooled) {
			if err := charge(s.Client.Collection("admission").Doc("open"), s.Open.DailyBytes, 1); err != nil {
				return err
			}
		}
		for ref, next := range charges {
			if err := tx.Set(ref, next); err != nil {
				return err
			}
		}
		result = created
		return tx.Set(reservationRef, created)
	})
	if err == nil && result.UploadID == created.UploadID {
		charge(ctx, Tally{UploadBytes: size})
	}
	return result, err
}

// chargeUpload returns the ledger at ref with size added, or ErrQuota when
// that would pass limit over the latest dates UTC dates.
func chargeUpload(tx *firestore.Transaction, ref *firestore.DocumentRef, size, limit, dates int64, now time.Time) (quota, error) {
	var q quota
	doc, err := tx.Get(ref)
	if err != nil && !notFound(err) {
		return q, err
	}
	if err == nil {
		if err := doc.DataTo(&q); err != nil {
			return q, err
		}
	}
	if q.Days == nil {
		q.Days = map[string]int64{}
	}
	day := now.Unix() / 86400
	var total int64
	for key, value := range q.Days {
		d, parseErr := strconv.ParseInt(key, 10, 64)
		if parseErr != nil || d > day || value < 0 {
			return q, ErrInvalid
		}
		if d <= day-dates {
			delete(q.Days, key)
		} else {
			if total > 1<<63-1-value {
				return q, ErrInvalid
			}
			total += value
		}
	}
	charge := reservationCharge(size)
	if total > limit-charge {
		return q, ErrQuota
	}
	q.Days[strconv.FormatInt(day, 10)] += charge
	return q, nil
}

func (s *Firestore) Reservation(ctx context.Context, repo, hash string, now time.Time) (UploadReservation, error) {
	doc, err := s.repo(repo).Collection("reservations").Doc(hash).Get(ctx)
	if notFound(err) {
		return UploadReservation{}, ErrNotFound
	}
	if err != nil {
		return UploadReservation{}, err
	}
	var item UploadReservation
	if err := doc.DataTo(&item); err != nil {
		return UploadReservation{}, err
	}
	if !item.ExpireAt.After(now) {
		return UploadReservation{}, ErrNotFound
	}
	return item, nil
}
