package passes

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Firestore struct{ Client *firestore.Client }
type storedPathset struct {
	Pathset  Pathset   `firestore:"pathset"`
	ExpireAt time.Time `firestore:"expire_at"`
}
type storedPass struct {
	Pass       Pass      `firestore:"pass"`
	Pathset    string    `firestore:"pathset"`
	Content    string    `firestore:"content"`
	DurationMS *int64    `firestore:"duration_ms"`
	ExpireAt   time.Time `firestore:"expire_at"`
}
type reservation struct {
	Size     int64     `firestore:"size"`
	Day      int64     `firestore:"day"`
	ExpireAt time.Time `firestore:"expire_at"`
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
func (s *Firestore) Pathsets(ctx context.Context, repo, key string, now time.Time) ([]Pathset, error) {
	it := s.key(repo, key).Collection("pathsets").Limit(128).Documents(ctx)
	defer it.Stop()
	sets := make([]storedPathset, 0)
	for {
		doc, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		var item storedPathset
		if err = doc.DataTo(&item); err != nil {
			return nil, err
		}
		if item.ExpireAt.After(now) {
			sets = append(sets, item)
		}
	}
	sort.Slice(sets, func(i, j int) bool { return sets[i].ExpireAt.After(sets[j].ExpireAt) })
	if len(sets) > 16 {
		sets = sets[:16]
	}
	out := make([]Pathset, 0, len(sets))
	for _, item := range sets {
		out = append(out, item.Pathset)
	}
	return out, nil
}
func (s *Firestore) Find(ctx context.Context, repo, key string, probes []Probe, now time.Time) ([]Pass, error) {
	out := make([]Pass, 0)
	seen := make(map[string]bool)
	for _, probe := range probes {
		it := s.key(repo, key).Collection("passes").Where("content", "==", probe.Content).Limit(256).Documents(ctx)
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
			if item.Pathset == probe.Pathset && item.ExpireAt.After(now) && !seen[item.Pass.Signature] {
				seen[item.Pass.Signature] = true
				out = append(out, item.Pass)
			}
		}
		it.Stop()
	}
	return out, nil
}
func notFound(err error) bool { return status.Code(err) == codes.NotFound }
func (s *Firestore) Publish(ctx context.Context, repo string, env Envelope, origin Origin, now time.Time) error {
	var duration *int64
	if env.DurationMS != nil {
		value := int64(*env.DurationMS)
		duration = &value
	}
	key := s.key(repo, env.Key)
	passRef := key.Collection("passes").Doc(env.Signature)
	setRef := key.Collection("pathsets").Doc(env.Pathset.ID)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		passSnap, passErr := tx.Get(passRef)
		if passErr != nil && !notFound(passErr) {
			return passErr
		}
		setSnap, setErr := tx.Get(setRef)
		if setErr != nil && !notFound(setErr) {
			return setErr
		}
		if passErr == nil {
			var old storedPass
			if err := passSnap.DataTo(&old); err != nil {
				return err
			}
			if old.ExpireAt.After(now) {
				// A duplicate changes duration alone, never proof, provenance or TTL.
				return tx.Update(passRef, []firestore.Update{{Path: "duration_ms", Value: duration}})
			}
		}
		if setErr == nil {
			var old storedPathset
			if err := setSnap.DataTo(&old); err != nil {
				return err
			}
			if old.ExpireAt.After(now) && !reflect.DeepEqual(old.Pathset, env.Pathset) {
				return ErrConflict
			}
		}
		if err := tx.Set(setRef, storedPathset{Pathset: env.Pathset, ExpireAt: now.Add(Retention)}); err != nil {
			return err
		}
		return tx.Set(passRef, storedPass{Pass: Pass{Signature: env.Signature, ProofHash: env.ProofHash, Origin: origin}, Pathset: env.Pathset.ID, Content: env.Content, DurationMS: duration, ExpireAt: now.Add(Retention)})
	})
}
func (s *Firestore) Contradict(ctx context.Context, repo, key, signature string, origin Origin, now time.Time) error {
	ref := s.key(repo, key).Collection("passes").Doc(signature)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		doc, err := tx.Get(ref)
		if notFound(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var item storedPass
		if err = doc.DataTo(&item); err != nil {
			return err
		}
		if !item.ExpireAt.After(now) {
			return ErrNotFound
		}
		if item.Pass.ContestedBy != nil {
			return nil
		}
		return tx.Update(ref, []firestore.Update{{Path: "pass.contested_by", Value: origin}})
	})
}
func (s *Firestore) Reserve(ctx context.Context, repo, hash string, size int64, now time.Time) error {
	base := s.repo(repo)
	quotaRef := base.Collection("quota").Doc("uploads")
	reservationRef := base.Collection("reservations").Doc(hash)
	day := now.Unix() / 86400
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		reserved, err := tx.Get(reservationRef)
		if err != nil && !notFound(err) {
			return err
		}
		if err == nil {
			var old reservation
			if err := reserved.DataTo(&old); err != nil {
				return err
			}
			if old.ExpireAt.After(now) {
				if old.Size != size {
					return ErrConflict
				}
				return nil
			}
		}
		doc, err := tx.Get(quotaRef)
		if err != nil && !notFound(err) {
			return err
		}
		q := quota{Days: map[string]int64{}}
		if err == nil {
			if err := doc.DataTo(&q); err != nil {
				return err
			}
			if q.Days == nil {
				q.Days = map[string]int64{}
			}
		}
		var total int64
		for k, v := range q.Days {
			d, parseErr := strconv.ParseInt(k, 10, 64)
			if parseErr != nil || d > day || v < 0 {
				return fmt.Errorf("invalid quota data")
			}
			if d < day-9 {
				delete(q.Days, k)
			} else {
				total += v
			}
		}
		charge := size
		if charge < 64<<10 {
			charge = 64 << 10
		}
		if total > RepoQuota-charge {
			return ErrQuota
		}
		q.Days[strconv.FormatInt(day, 10)] += charge
		if err := tx.Set(quotaRef, q); err != nil {
			return err
		}
		// A reservation is usable for at most one day. Quota remains charged
		// for ten UTC days, covering the upload window and eight-day lifecycle.
		return tx.Set(reservationRef, reservation{Size: size, Day: day, ExpireAt: now.Add(24 * time.Hour)})
	})
}
func (s *Firestore) Reservation(ctx context.Context, repo, hash string, now time.Time) (int64, error) {
	doc, err := s.repo(repo).Collection("reservations").Doc(hash).Get(ctx)
	if notFound(err) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var item reservation
	if err := doc.DataTo(&item); err != nil {
		return 0, err
	}
	if !item.ExpireAt.After(now) {
		return 0, ErrNotFound
	}
	return item.Size, nil
}
