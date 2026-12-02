package ingest

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

var ErrCap = errors.New("project daily cap reached")

type Clock interface{ Now() time.Time }
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

type Service struct {
	Store    store.Store
	Key      []byte
	Clock    Clock
	mu       sync.Mutex
	capped   map[string]struct{}
	launched map[store.Source]bool
}

func New(s store.Store, key []byte, clock Clock) *Service {
	if clock == nil {
		clock = realClock{}
	}
	return &Service{Store: s, Key: append([]byte(nil), key...), Clock: clock, capped: map[string]struct{}{}, launched: map[store.Source]bool{}}
}

func (s *Service) Accept(ctx context.Context, r schema.Report) error {
	if !r.Valid() {
		return schema.ErrInvalid
	}
	pkey, err := identity.PKey(s.Key, r.Project)
	if err != nil {
		return schema.ErrInvalid
	}
	now := s.Clock.Now().UTC()
	day := now.Format("2006-01-02")
	source := store.Source(r.Source)
	var absent bool
	update := func(admitted bool) error {
		absent = false
		return s.Store.Update(ctx, func(tx store.Tx) error {
			job, exists, err := tx.Job(r.Report)
			if err != nil {
				return err
			}
			if exists {
				if job.Source != source || job.PKey != pkey || source != store.CI || !now.Before(job.AcceptedAt.Add(48*time.Hour)) || r.Seq <= job.Seq || !r.Counters.Monotone(job.Counters) {
					return nil
				}
				job.Seq = r.Seq
				job.Counters = r.Counters
				return tx.PutJob(job)
			}
			if !admitted {
				absent = true
				return nil
			}
			project, found, err := tx.Project(pkey)
			if err != nil {
				return err
			}
			if !found {
				project = store.Project{ID: pkey}
			}
			var last, prev *string
			if source == store.CI {
				last, prev = &project.LastDay, &project.PrevDay
			} else {
				last, prev = &project.DevLastDay, &project.DevPrevDay
			}
			changed := *last != day
			if changed {
				*prev = *last
				*last = day
			}
			cutoff := now.AddDate(0, 0, -29).Format("2006-01-02")
			established := *prev != "" && *prev >= cutoff && *prev < day
			midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
			latest := project.LastDay
			if project.DevLastDay > latest {
				latest = project.DevLastDay
			}
			expiry, err := time.Parse("2006-01-02", latest)
			if err != nil {
				return store.ErrBadDoc
			}
			project.ExpireAt = expiry.AddDate(0, 0, 35)
			job = store.Job{ID: r.Report, PKey: pkey, Source: source, Day: day, Established: established, Seq: r.Seq, AcceptedAt: now, Counters: r.Counters, ExpireAt: midnight.AddDate(0, 0, 35)}
			if err := tx.PutJob(job); err != nil {
				return err
			}
			if changed {
				return tx.PutProject(project)
			}
			return nil
		})
	}
	if err := update(false); err != nil {
		return err
	}
	if absent {
		capKey := pkey + "/" + string(source) + "/" + day
		s.mu.Lock()
		_, capped := s.capped[capKey]
		s.mu.Unlock()
		if capped {
			return ErrCap
		}
		count, err := s.Store.Count(ctx, store.Filter{PKey: pkey, Source: source, Days: []string{day}})
		if err != nil {
			return err
		}
		max := int64(20_000)
		if source == store.Developer {
			max = 10_000
		}
		// Count precedes the transaction. Concurrent admissions can overshoot by at most the in-flight requests across instances.
		if count >= max {
			s.mu.Lock()
			if len(s.capped) >= 10_000 {
				s.capped = map[string]struct{}{}
			}
			s.capped[capKey] = struct{}{}
			s.mu.Unlock()
			return ErrCap
		}
		if err := update(true); err != nil {
			return err
		}
	}
	s.mu.Lock()
	launched := s.launched[source]
	s.mu.Unlock()
	if !launched {
		if err := s.Store.MarkLaunch(ctx, source, day); err != nil {
			return err
		}
		s.mu.Lock()
		s.launched[source] = true
		s.mu.Unlock()
	}
	return nil
}
