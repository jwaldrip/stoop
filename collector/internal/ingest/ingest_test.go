package ingest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }
func report(id int, source string) schema.Report {
	return schema.Report{V: 1, Source: source, Report: fmt.Sprintf("%032x", id), Seq: 1, Project: strings.Repeat("a", 64), Counters: schema.Counters{Checks: 1}}
}

func get(t *testing.T, s store.Store, id string) store.Job {
	t.Helper()
	var j store.Job
	err := s.Update(context.Background(), func(tx store.Tx) error {
		var ok bool
		var err error
		j, ok, err = tx.Job(id)
		if err != nil {
			return err
		}
		if !ok {
			return store.ErrBadDoc
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func accept(t *testing.T, s *Service, r schema.Report, want bool) {
	t.Helper()
	got, err := s.Accept(context.Background(), r, r.Project)
	if err != nil || got != want {
		t.Fatalf("changed=%v err=%v", got, err)
	}
}

func TestMonotoneAndAgeBoundaries(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeClock{start}
	db := memory.New()
	s := New(db, make([]byte, 32), clock)
	first := report(1, schema.GitHubActions)
	accept(t, s, first, true)
	accept(t, s, first, false)
	newer := first
	newer.Seq = 2
	newer.Checks = 2
	clock.now = start.Add(48*time.Hour - time.Second)
	accept(t, s, newer, true)
	after := newer
	after.Seq = 3
	after.Checks = 3
	clock.now = start.Add(48 * time.Hour)
	accept(t, s, after, false)
	if got := get(t, db, first.Report); got.Seq != 2 || got.Counters.Checks != 2 || !got.AcceptedAt.Equal(start) || !got.ExpireAt.Equal(start.AddDate(0, 0, store.JobTTLDays)) {
		t.Fatalf("stored job %+v", got)
	}
	lower := newer
	lower.Seq = 4
	lower.Checks = 1
	clock.now = start.Add(time.Hour)
	accept(t, s, lower, false)
	other := newer
	other.Seq = 4
	other.Project = strings.Repeat("b", 64)
	accept(t, s, other, false)
	other = newer
	other.Source = schema.Developer
	other.Seq = 1
	accept(t, s, other, false)
}

func TestEstablishedIsSeparatePerSource(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeClock{start}
	db := memory.New()
	s := New(db, make([]byte, 32), clock)
	a := report(1, schema.GitHubActions)
	accept(t, s, a, true)
	if get(t, db, a.Report).Established {
		t.Fatal("first report established")
	}
	clock.now = start.AddDate(0, 0, 29)
	b := report(2, schema.GitHubActions)
	accept(t, s, b, true)
	if !get(t, db, b.Report).Established {
		t.Fatal("29-day report not established")
	}
	d := report(3, schema.Developer)
	accept(t, s, d, true)
	if get(t, db, d.Report).Established {
		t.Fatal("CI established developer source")
	}
	clock.now = clock.now.AddDate(0, 0, 1)
	e := report(4, schema.Developer)
	accept(t, s, e, true)
	if !get(t, db, e.Report).Established {
		t.Fatal("developer source not established")
	}
	isolated := report(5, schema.GitHubActions)
	isolated.Project = strings.Repeat("b", 64)
	clock.now = start
	accept(t, s, isolated, true)
	clock.now = start.AddDate(0, 0, 30)
	later := isolated
	later.Report = report(6, schema.GitHubActions).Report
	accept(t, s, later, true)
	if get(t, db, later.Report).Established {
		t.Fatal("30-day report established")
	}
}

func TestLatestAcceptedReportDeterminesTiming(t *testing.T) {
	db := memory.New()
	clock := &fakeClock{time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := New(db, make([]byte, 32), clock)
	r := report(50, schema.GitHubActions)
	baseline := int64(0)
	r.BaselineMS = &baseline
	accept(t, s, r, true)
	if j := get(t, db, r.Report); j.Timed == nil || j.Timed.BaselineMS != 0 {
		t.Fatalf("zero timing: %+v", j.Timed)
	}
	r.Seq, r.Checks, baseline = 2, 2, 100
	r.Skipped, r.SavedMS, r.LargestSavedMS, r.OverheadMS = 1, 30, 30, 50
	work := int64(40)
	r.WorkMS = &work
	accept(t, s, r, true)
	older := r
	older.Seq, older.BaselineMS, older.WorkMS = 1, nil, nil
	accept(t, s, older, false)
	if j := get(t, db, r.Report); j.Timed == nil || j.Timed.BaselineMS != 100 || j.Timed.Work != (store.Work{Jobs: 1, BaselineMS: 100, WorkMS: 40}) {
		t.Fatalf("older changed timing: %+v", j.Timed)
	}
	r.Seq, r.Checks, r.WorkMS = 3, 3, nil
	accept(t, s, r, true)
	if j := get(t, db, r.Report); j.Timed == nil || j.Timed.Work != (store.Work{}) || j.Counters.SavedMS != 30 {
		t.Fatalf("legacy update did not clear work or changed counters: %+v", j)
	}
	r.Seq, r.Checks, r.BaselineMS = 4, 4, nil
	accept(t, s, r, true)
	if j := get(t, db, r.Report); j.Timed != nil {
		t.Fatalf("legacy latest kept timing: %+v", j.Timed)
	}
}

func TestJobsBeyondFormerDailyLimits(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	expiry := time.Date(2026, 2, 5, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		source string
		jobs   int
	}{{schema.GitHubActions, 20_000}, {schema.Developer, 10_000}} {
		t.Run(tc.source, func(t *testing.T) {
			db := memory.New()
			key := make([]byte, 32)
			s := New(db, key, &fakeClock{now})
			first := report(tc.jobs+1, tc.source)
			pkey, err := identity.PKey(key, first.Project)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Update(t.Context(), func(tx store.Tx) error {
				j := store.Job{PKey: pkey, Source: store.Source(tc.source), Day: "2026-01-01", Seq: 1, AcceptedAt: now, ExpireAt: expiry, Counters: schema.Counters{Checks: 1}}
				for i := range tc.jobs {
					j.ID = fmt.Sprintf("%032x", i+1)
					if err := tx.PutJob(j); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			accept(t, s, first, true)
			next := report(tc.jobs+2, tc.source)
			accept(t, s, next, true)
			accept(t, s, next, false)
			if job := get(t, db, next.Report); !job.AcceptedAt.Equal(now) || !job.ExpireAt.Equal(expiry) {
				t.Fatalf("job dates: accepted=%s expires=%s", job.AcceptedAt, job.ExpireAt)
			}
			invalid := report(tc.jobs+3, tc.source)
			invalid.SavedMS = -1
			if changed, err := s.Accept(t.Context(), invalid, invalid.Project); changed || !errors.Is(err, schema.ErrInvalid) {
				t.Fatalf("negative savings: changed=%v err=%v", changed, err)
			}
			agg, err := db.Aggregate(t.Context(), store.Filter{PKey: pkey, Source: store.Source(tc.source), Days: []string{"2026-01-01"}})
			if want := int64(tc.jobs + 2); err != nil || agg.Jobs != want || agg.Counters.Checks != want {
				t.Fatalf("jobs=%d checks=%d err=%v, want %d distinct jobs", agg.Jobs, agg.Counters.Checks, err, want)
			}
		})
	}
}
