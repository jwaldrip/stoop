package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

// WorkContract mixes legacy, timed-only and work reports through the same backend.
func WorkContract(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	timing := store.Timed{Jobs: 1, Checks: 1, SavedMS: 40, BaselineMS: 100}
	withWork := timing
	withWork.Work = store.Work{Jobs: 1, BaselineMS: 100, WorkMS: 50}
	for i, tm := range []*store.Timed{nil, &timing, &withWork} {
		j := store.Job{
			ID: fmt.Sprintf("mixed-%d", i), PKey: "mixed", Source: store.CI,
			Day: "2026-11-20", Established: true, Seq: 1, AcceptedAt: now,
			ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 40, LargestSavedMS: 40}, Timed: tm,
		}
		if err := s.Update(ctx, func(tx store.Tx) error { return tx.PutJob(j) }); err != nil {
			t.Fatal(err)
		}
	}
	a, err := s.Aggregate(ctx, store.Filter{Source: store.CI, Days: []string{"2026-11-20"}})
	if err != nil || a.Jobs != 3 || a.Counters.SavedMS != 120 ||
		a.Timed.Jobs != 2 || a.Timed.BaselineMS != 200 ||
		a.Timed.Work != (store.Work{Jobs: 1, BaselineMS: 100, WorkMS: 50}) {
		t.Fatalf("mixed aggregate=%+v err=%v", a, err)
	}
}

// SumsContract holds Sums to Aggregate. For each filter a badge can send, the
// three sums must equal both the value worked out by hand and the matching
// fields of Aggregate. It seeds its own jobs in a window no other contract
// uses, including jobs that share a day across the 15-day chunk boundary and
// jobs a filter must leave out. A filter that names no project, which would
// select every project's jobs, must be refused.
func SumsContract(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()
	at := time.Date(2021, 3, 1, 12, 0, 0, 0, time.UTC)
	window := make([]string, 30)
	for i := range window {
		window[i] = at.AddDate(0, 0, i).Format("2006-01-02")
	}
	var jobs []store.Job
	put := func(pkey string, source store.Source, day string, c schema.Counters) {
		jobs = append(jobs, store.Job{ID: fmt.Sprintf("sums-%s-%d", pkey, len(jobs)), PKey: pkey, Source: source, Day: day, Established: true, Seq: 1, AcceptedAt: at, ExpireAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Counters: c})
	}
	put("sums-a", store.CI, window[0], schema.Counters{Checks: 2, Skipped: 1, SavedMS: 60_000, OverheadMS: 5_000, LargestSavedMS: 60_000, InputsChecked: 3})
	put("sums-a", store.CI, window[14], schema.Counters{Checks: 1, Skipped: 1, SavedMS: 120_000, OverheadMS: 20_000, LargestSavedMS: 120_000})
	put("sums-a", store.CI, window[15], schema.Counters{Checks: 1, Skipped: 1, SavedMS: 180_000, OverheadMS: 1_000, LargestSavedMS: 180_000})
	put("sums-a", store.CI, window[15], schema.Counters{Checks: 1, OverheadMS: 4_000})
	put("sums-a", store.CI, window[29], schema.Counters{Checks: 1, OverheadMS: 90_000})
	put("sums-a", store.Developer, window[3], schema.Counters{Checks: 3, Skipped: 2, SavedMS: 999_999, OverheadMS: 111, LargestSavedMS: 999_999})
	put("sums-a", store.CI, at.AddDate(0, 0, -1).Format("2006-01-02"), schema.Counters{Checks: 1, Skipped: 1, SavedMS: 5_000_000_000, LargestSavedMS: 5_000_000_000})
	put("sums-b", store.CI, window[3], schema.Counters{Checks: 1, Skipped: 1, SavedMS: 777_777, OverheadMS: 7, LargestSavedMS: 777_777})
	if err := s.Update(ctx, func(tx store.Tx) error {
		for _, j := range jobs {
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		filter store.Filter
		want   store.Sums
	}{
		{"thirty days", store.Filter{PKey: "sums-a", Source: store.CI, Days: window}, store.Sums{Jobs: 5, SavedMS: 360_000, OverheadMS: 120_000}},
		{"first chunk", store.Filter{PKey: "sums-a", Source: store.CI, Days: window[:15]}, store.Sums{Jobs: 2, SavedMS: 180_000, OverheadMS: 25_000}},
		{"second chunk", store.Filter{PKey: "sums-a", Source: store.CI, Days: window[15:]}, store.Sums{Jobs: 3, SavedMS: 180_000, OverheadMS: 95_000}},
		{"across the chunk boundary", store.Filter{PKey: "sums-a", Source: store.CI, Days: window[14:16]}, store.Sums{Jobs: 3, SavedMS: 300_000, OverheadMS: 25_000}},
		{"one day", store.Filter{PKey: "sums-a", Source: store.CI, Days: window[29:]}, store.Sums{Jobs: 1, OverheadMS: 90_000}},
		{"developer jobs", store.Filter{PKey: "sums-a", Source: store.Developer, Days: window}, store.Sums{Jobs: 1, SavedMS: 999_999, OverheadMS: 111}},
		{"another project", store.Filter{PKey: "sums-b", Source: store.CI, Days: window}, store.Sums{Jobs: 1, SavedMS: 777_777, OverheadMS: 7}},
		{"no jobs", store.Filter{PKey: "sums-none", Source: store.CI, Days: window}, store.Sums{}},
	} {
		got, err := s.Sums(ctx, tc.filter)
		if err != nil || got != tc.want {
			t.Fatalf("%s: sums=%+v err=%v, want %+v", tc.name, got, err, tc.want)
		}
		agg, err := s.Aggregate(ctx, tc.filter)
		if err != nil || got != (store.Sums{Jobs: agg.Jobs, SavedMS: agg.Counters.SavedMS, OverheadMS: agg.Counters.OverheadMS}) {
			t.Fatalf("%s: sums=%+v but aggregate has jobs=%d saved=%d overhead=%d err=%v", tc.name, got, agg.Jobs, agg.Counters.SavedMS, agg.Counters.OverheadMS, err)
		}
	}
	for _, tc := range []struct {
		name   string
		filter store.Filter
	}{
		{"no project", store.Filter{Source: store.CI, Days: window}},
		{"no days", store.Filter{PKey: "sums-a", Source: store.CI}},
		{"thirty-one days", store.Filter{PKey: "sums-a", Source: store.CI, Days: append(append([]string(nil), window...), "2021-03-31")}},
		{"unknown source", store.Filter{PKey: "sums-a", Source: "other", Days: window}},
	} {
		if got, err := s.Sums(ctx, tc.filter); !errors.Is(err, store.ErrBadDoc) || got != (store.Sums{}) {
			t.Fatalf("%s: sums=%+v err=%v, want %v", tc.name, got, err, store.ErrBadDoc)
		}
	}
}

// Run exercises the same transaction and read contract for each backend.
func Run(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	job := func(id string) store.Job {
		return store.Job{ID: id, PKey: "project", Source: store.CI, Day: "2026-12-02", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}
	}
	err := s.Update(ctx, func(tx store.Tx) error {
		if err := tx.PutJob(job("rollback")); err != nil {
			return err
		}
		_, _, err := tx.Job("rollback")
		return err
	})
	if !errors.Is(err, store.ErrReadAfterWrite) {
		t.Fatalf("read after write: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := range 32 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("job-%02d", i)
			errs <- s.Update(ctx, func(tx store.Tx) error {
				_, exists, err := tx.Job(id)
				if err != nil {
					return err
				}
				if exists {
					return fmt.Errorf("unexpected existing row")
				}
				return tx.PutJob(job(id))
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	f := store.Filter{PKey: "project", Source: store.CI, Days: []string{"2026-12-02"}}
	count, err := s.Count(ctx, f)
	if err != nil || count != 32 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	agg, err := s.Aggregate(ctx, f)
	if err != nil || agg.Jobs != 32 || agg.Counters.Checks != 32 {
		t.Fatalf("aggregate=%+v err=%v", agg, err)
	}
	errs = make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(seq int64) {
			defer wg.Done()
			errs <- s.Update(ctx, func(tx store.Tx) error {
				j, ok, err := tx.Job("job-00")
				if err != nil {
					return err
				}
				if !ok {
					return store.ErrBadDoc
				}
				if seq > j.Seq {
					j.Seq = seq
					j.Counters.Checks = seq
					return tx.PutJob(j)
				}
				return nil
			})
		}(int64(16 - i))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	err = s.Update(ctx, func(tx store.Tx) error {
		j, ok, err := tx.Job("job-00")
		if err != nil {
			return err
		}
		if !ok || j.Seq != 16 {
			return fmt.Errorf("wrong final sequence")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	p := store.Project{ID: "project", LastDay: "2026-12-02", PrevDay: "2026-12-01", ExpireAt: now.AddDate(0, 0, 35)}
	if err := s.Update(ctx, func(tx store.Tx) error { return tx.PutProject(p) }); err != nil {
		t.Fatal(err)
	}
	exists, err := s.HasProject(ctx, "project")
	if err != nil || !exists {
		t.Fatalf("project=%v %v", exists, err)
	}
	n, err := s.ProjectsSince(ctx, "2026-11-03")
	if err != nil || n != 1 {
		t.Fatalf("projects=%d %v", n, err)
	}
	d := store.Day{Date: "2026-12-01", CI: store.Agg{Jobs: 1, Counters: schema.Counters{Checks: 1}}}
	if _, err := store.Init(ctx, s, "2026-11-30"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Fold(ctx, s, d); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Fold(ctx, s, d); !errors.Is(err, store.ErrExists) {
		t.Fatalf("duplicate day: %v", err)
	}
	days, err := s.Days(ctx, "2026-12-01", "2026-12-01")
	if err != nil || len(days) != 1 || days[0].Date != d.Date {
		t.Fatalf("days=%+v %v", days, err)
	}
	if err := s.MarkLaunch(ctx, store.CI, "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkLaunch(ctx, store.CI, "2026-12-02"); err != nil {
		t.Fatal(err)
	}
	ci, dev, err := s.Launch(ctx)
	if err != nil || ci != "2026-12-01" || dev != "" {
		t.Fatalf("launch=%s/%s %v", ci, dev, err)
	}
	removed, complete, err := s.DeleteProject(ctx, "project", 10)
	if err != nil || removed != 10 || complete {
		t.Fatalf("partial delete=%d/%v %v", removed, complete, err)
	}
	removed, complete, err = s.DeleteProject(ctx, "project", 100)
	if err != nil || removed != 22 || !complete {
		t.Fatalf("final delete=%d/%v %v", removed, complete, err)
	}
	err = s.Update(ctx, func(tx store.Tx) error {
		for i, j := range []store.Job{
			{ID: "first-ci", PKey: "first", Source: store.CI, Day: "2020-10-05", Established: true},
			{ID: "first-ci-2", PKey: "first", Source: store.CI, Day: "2020-10-09", Established: true},
			{ID: "first-dev", PKey: "first", Source: store.Developer, Day: "2020-10-04", Established: true},
			{ID: "first-unestablished", PKey: "first", Source: store.CI, Day: "2020-10-03"},
			{ID: "late-unestablished", PKey: "late", Source: store.CI, Day: "2020-10-29"},
		} {
			j.Seq = int64(i + 1)
			j.Counters = schema.Counters{Checks: 1, Skipped: 1}
			j.ExpireAt = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		source         store.Source
		from, to, want string
		found          bool
	}{
		{store.CI, "2020-10-01", "2020-10-31", "2020-10-03", true},
		{store.CI, "2020-10-06", "2020-10-31", "2020-10-09", true},
		{store.CI, "2020-10-10", "2020-10-24", "", false},
		{store.Developer, "2019-01-01", "2020-10-31", "2020-10-04", true},
	} {
		got, found, err := s.FirstDay(ctx, tc.source, tc.from, tc.to)
		if err != nil || got != tc.want || found != tc.found {
			t.Fatalf("first day=%q/%v err=%v", got, found, err)
		}
	}
	if _, _, err := s.FirstDay(ctx, store.CI, "bad", "2020-10-31"); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("bad range=%v", err)
	}

	dates := make([]string, 30)
	start := time.Date(2020, 10, 1, 0, 0, 0, 0, time.UTC)
	for i := range dates {
		dates[i] = start.AddDate(0, 0, i).Format("2006-01-02")
	}
	for _, tc := range []struct {
		filter store.Filter
		want   int64
	}{
		{store.Filter{Source: store.CI, Days: dates}, 4},
		{store.Filter{Source: store.Developer, Days: dates}, 1},
		{store.Filter{PKey: "first", Source: store.CI, Days: dates}, 3},
		{store.Filter{PKey: "other", Source: store.CI, Days: dates}, 0},
	} {
		count, err := s.Count(ctx, tc.filter)
		if err != nil || count != tc.want {
			t.Fatalf("count for %+v = %d, %v; want %d", tc.filter, count, err, tc.want)
		}
		aggregate, err := s.Aggregate(ctx, tc.filter)
		if err != nil || aggregate.Jobs != tc.want || aggregate.JobsSkipping != tc.want || aggregate.Counters.Checks != tc.want {
			t.Fatalf("aggregate for %+v = %+v, %v; want %d skipping jobs and checks", tc.filter, aggregate, err, tc.want)
		}
	}

	if err := s.Update(ctx, func(tx store.Tx) error {
		if err := tx.PutProject(store.Project{ID: "new-ci", LastDay: "2026-12-02", ExpireAt: now.AddDate(0, 0, 35)}); err != nil {
			return err
		}
		if err := tx.PutProject(store.Project{ID: "old-ci", LastDay: "2026-11-01", ExpireAt: now.AddDate(0, 0, 35)}); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: "developer-only", DevLastDay: "2026-12-02", ExpireAt: now.AddDate(0, 0, 35)})
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ProjectsSince(ctx, "2026-12-01"); err != nil || n != 1 {
		t.Fatalf("first-day projects=%d err=%v", n, err)
	}
	runFoldContract(t, s)
}
