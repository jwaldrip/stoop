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

type (
	Clock     interface{ Now() time.Time }
	realClock struct{}
)

func (realClock) Now() time.Time { return time.Now() }

type Service struct {
	Store         store.Store
	Key           []byte
	Clock         Clock
	mu            sync.Mutex
	capped        map[string]struct{}
	admissionMu   sync.Mutex
	admissionDay  string
	newProjects   int
	ownerProjects map[string]int
}

func New(s store.Store, key []byte, clock Clock) *Service {
	if clock == nil {
		clock = realClock{}
	}
	return &Service{Store: s, Key: append([]byte(nil), key...), Clock: clock, capped: map[string]struct{}{}}
}

func (s *Service) Accept(ctx context.Context, r schema.Report, project, owner string) (bool, error) {
	if !r.Valid() {
		return false, schema.ErrInvalid
	}
	pkey, err := identity.PKey(s.Key, project)
	if err != nil {
		return false, schema.ErrInvalid
	}
	now := s.Clock.Now().UTC()
	day := now.Format("2006-01-02")
	source := store.Source(r.Source)
	var timed *store.Timed
	if source == store.CI && r.BaselineMS != nil {
		timed = &store.Timed{Jobs: 1, Checks: r.Checks, SavedMS: r.SavedMS, OverheadMS: r.OverheadMS, BaselineMS: *r.BaselineMS}
		if r.WorkMS != nil {
			timed.Work = store.Work{Jobs: 1, BaselineMS: *r.BaselineMS, WorkMS: *r.WorkMS}
		}
	}
	var absent, changed, createdProject bool
	update := func(admitted bool) error {
		return s.Store.Update(ctx, func(tx store.Tx) error {
			absent, changed, createdProject = false, false, false
			job, exists, err := tx.Job(r.Report)
			if err != nil {
				return err
			}
			if exists {
				if job.Source != source || job.PKey != pkey {
					return nil
				}
				if source != store.CI || !now.Before(job.AcceptedAt.Add(48*time.Hour)) || r.Seq <= job.Seq || !r.Counters.Monotone(job.Counters) {
					return nil
				}
				changed = true
				job.Seq = r.Seq
				job.Counters = r.Counters
				job.Timed = timed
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
				if s.newProjects >= 1000 || s.ownerProjects[owner] >= 50 {
					return ErrCap
				}
				createdProject = true
				project = store.Project{ID: pkey}
			}
			ciLaunch, devLaunch, err := tx.Launch()
			if err != nil {
				return err
			}
			launchChanged := false
			if source == store.CI && (ciLaunch == "" || day < ciLaunch) {
				ciLaunch, launchChanged = day, true
			}
			if source == store.Developer && (devLaunch == "" || day < devLaunch) {
				devLaunch, launchChanged = day, true
			}
			var last, prev *string
			if source == store.CI {
				last, prev = &project.LastDay, &project.PrevDay
			} else {
				last, prev = &project.DevLastDay, &project.DevPrevDay
			}
			oldLast, oldPrev := *last, *prev
			prior := ""
			switch {
			case oldLast == "":
				*last = day
			case day > oldLast:
				prior, *prev, *last = oldLast, oldLast, day
			case day == oldLast:
				prior = oldPrev
			default:
				if oldPrev != "" && oldPrev < day {
					prior = oldPrev
				}
				if day > oldPrev {
					*prev = day
				}
			}
			cutoff := now.AddDate(0, 0, -29).Format("2006-01-02")
			established := prior != "" && prior >= cutoff && prior < day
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
			job = store.Job{ID: r.Report, PKey: pkey, Source: source, Day: day, Established: established, Seq: r.Seq, AcceptedAt: now, Counters: r.Counters, Timed: timed, ExpireAt: midnight.AddDate(0, 0, store.JobTTLDays)}
			changed = true
			if err := tx.PutJob(job); err != nil {
				return err
			}
			// The marker serializes new jobs against the final deletion check.
			if err := tx.PutProject(project); err != nil {
				return err
			}
			if launchChanged {
				return tx.PutLaunch(ciLaunch, devLaunch)
			}
			return nil
		})
	}
	if err := update(false); err != nil {
		return false, err
	}
	if absent {
		capKey := pkey + "/" + string(source) + "/" + day
		s.mu.Lock()
		_, capped := s.capped[capKey]
		s.mu.Unlock()
		if capped {
			return false, ErrCap
		}
		count, err := s.Store.Count(ctx, store.Filter{PKey: pkey, Source: source, Days: []string{day}})
		if err != nil {
			return false, err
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
			return false, ErrCap
		}
		s.admissionMu.Lock()
		defer s.admissionMu.Unlock()
		if s.admissionDay != day {
			s.admissionDay = day
			s.newProjects = 0
			s.ownerProjects = make(map[string]int)
		}
		if err := update(true); err != nil {
			return false, err
		}
		if createdProject {
			s.newProjects++
			s.ownerProjects[owner]++
		}
	}
	return changed, nil
}
