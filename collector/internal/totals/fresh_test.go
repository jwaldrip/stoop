package totals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

func putFreshJob(t *testing.T, db *memory.Store, id, project string, at time.Time, checks int64) {
	t.Helper()
	job := store.Job{ID: id, PKey: project, Source: store.CI, Day: date(at), Seq: checks, AcceptedAt: at, ExpireAt: at.AddDate(0, 0, store.JobTTLDays), Counters: schema.Counters{Checks: checks}}
	if err := db.Update(context.Background(), func(tx store.Tx) error {
		if err := tx.PutJob(job); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: project, LastDay: date(at)})
	}); err != nil {
		t.Fatal(err)
	}
}

func readFreshTotals(t *testing.T, s *Service) Response {
	t.Helper()
	body, err := s.Totals(context.Background(), true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var result Response
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestFirstDaysCount(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	launch := now.AddDate(0, 0, -4)
	putFreshJob(t, db, "folded", "first", launch, 1)
	putFreshJob(t, db, "live", "second", now, 2)
	if err := db.MarkLaunch(ctx, store.CI, date(launch)); err != nil {
		t.Fatal(err)
	}
	result := readFreshTotals(t, New(db, func() time.Time { return now }, nil))
	if result.Last30.Jobs != 2 || result.Last30.Metrics.Checks != 3 || result.Last30.Projects == nil || *result.Last30.Projects != 2 || result.Since.Jobs != 2 || result.Since.Metrics.Checks != 3 {
		t.Fatalf("first-day totals: %+v", result)
	}
	cp, ok, err := db.Checkpoint(ctx)
	if err != nil || !ok || cp.Through < date(launch) || cp.CI.Jobs != 1 || cp.CI.Counters.Checks != 1 {
		t.Fatalf("folded first day: %+v present=%v err=%v", cp, ok, err)
	}
}

func TestRecoveryIncludesFirstDay(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	launch := now.AddDate(0, 0, -40)
	putFreshJob(t, db, "old", "old-project", launch, 1)
	putFreshJob(t, db, "today", "project", now, 2)
	if err := db.MarkLaunch(ctx, store.CI, date(launch)); err != nil {
		t.Fatal(err)
	}
	got := readFreshTotals(t, New(db, func() time.Time { return now }, nil))
	if got.Last30.Jobs != 1 || got.Last30.Metrics.Checks != 2 || got.Last30.Projects == nil || *got.Last30.Projects != 1 || got.Since.Jobs != 2 || got.Since.Metrics.Checks != 3 {
		t.Fatalf("recovery omitted first day: %+v", got)
	}
	cp, ok, err := db.Checkpoint(ctx)
	if err != nil || !ok || cp.CI.Jobs != 1 || cp.CI.Counters.Checks != 1 {
		t.Fatalf("recovered checkpoint=%+v present=%v err=%v", cp, ok, err)
	}
}

func TestFreshReadsObserveReplacementAcrossInstancesAndDeletion(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	if err := db.MarkLaunch(ctx, store.CI, date(now)); err != nil {
		t.Fatal(err)
	}
	a := New(db, func() time.Time { return now }, nil)
	b := New(db, func() time.Time { return now }, nil)
	if got := readFreshTotals(t, a); got.Last30.Jobs != 0 {
		t.Fatalf("initial: %+v", got)
	}
	putFreshJob(t, db, "job", "project", now, 1)
	if got := readFreshTotals(t, a); got.Last30.Jobs != 1 || got.Since.Jobs != 1 || got.Last30.Metrics.Checks != 1 {
		t.Fatalf("new job: %+v", got)
	}
	putFreshJob(t, db, "job", "project", now, 2)
	now = now.Add(time.Minute)
	for _, service := range []*Service{a, b} {
		got := readFreshTotals(t, service)
		if got.Last30.Jobs != 1 || got.Since.Jobs != 1 || got.Last30.Metrics.Checks != 2 || got.Since.Metrics.Checks != 2 {
			t.Fatalf("replacement: %+v", got)
		}
	}
	if _, done, err := db.DeleteProject(ctx, "project", 10); err != nil || !done {
		t.Fatalf("delete: done=%v err=%v", done, err)
	}
	if got := readFreshTotals(t, a); got.Last30.Jobs != 0 || got.Since.Jobs != 0 || *got.Last30.Projects != 0 {
		t.Fatalf("deleted: %+v", got)
	}
}

// putBadgeJob stores a CI job that saved savedMS, so that a badge shows it.
func putBadgeJob(t *testing.T, db *memory.Store, id, project string, at time.Time, savedMS int64) {
	t.Helper()
	job := store.Job{ID: id, PKey: project, Source: store.CI, Day: date(at), Seq: 1, AcceptedAt: at, ExpireAt: at.AddDate(0, 0, store.JobTTLDays), Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: savedMS, LargestSavedMS: savedMS}}
	if err := db.Update(context.Background(), func(tx store.Tx) error {
		if err := tx.PutJob(job); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: project, LastDay: date(at)})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBadgeObservesReplacementAcrossInstancesAndDeletion(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	a := New(db, func() time.Time { return now }, nil)
	b := New(db, func() time.Time { return now }, nil)
	read := func(s *Service) []byte {
		t.Helper()
		got, err := s.Badge(ctx, "project", true, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		return got.SVG
	}
	if got := read(a); !bytes.Equal(got, wantBadge(t, nil)) {
		t.Fatalf("before the first report: %s", got)
	}
	putBadgeJob(t, db, "job", "project", now, 60_000)
	now = now.Add(time.Minute)
	for _, service := range []*Service{a, b} {
		if got := read(service); !bytes.Equal(got, wantBadge(t, new(int64(60_000)))) {
			t.Fatalf("new job: %s", got)
		}
	}
	putBadgeJob(t, db, "job", "project", now, 120_000)
	now = now.Add(time.Minute)
	for _, service := range []*Service{a, b} {
		if got := read(service); !bytes.Equal(got, wantBadge(t, new(int64(120_000)))) {
			t.Fatalf("replacement: %s", got)
		}
	}
	if _, done, err := db.DeleteProject(ctx, "project", 10); err != nil || !done {
		t.Fatalf("delete: done=%v err=%v", done, err)
	}
	now = now.Add(time.Minute)
	for _, service := range []*Service{a, b} {
		if got := read(service); !bytes.Equal(got, wantBadge(t, nil)) {
			t.Fatalf("deleted: %s", got)
		}
	}
}

type blockedProjects struct {
	store.Store
	started chan struct{}
	release chan struct{}
	calls   atomic.Int64
}

func (s *blockedProjects) ProjectsSince(ctx context.Context, from string) (int64, error) {
	if s.calls.Add(1) == 1 {
		close(s.started)
		select {
		case <-s.release:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	return s.Store.ProjectsSince(ctx, from)
}

func TestFirstReportAcrossUTCMidnight(t *testing.T) {
	before := time.Date(2026, 12, 14, 23, 59, 59, 0, time.UTC)
	after := before.Add(time.Second)
	db := memory.New()
	putFreshJob(t, db, "old", "existing", before, 1)
	if err := db.MarkLaunch(context.Background(), store.CI, date(before)); err != nil {
		t.Fatal(err)
	}
	backend := &blockedProjects{Store: db, started: make(chan struct{}), release: make(chan struct{})}
	var crossed atomic.Bool
	s := New(backend, func() time.Time {
		if crossed.Load() {
			return after
		}
		return before
	}, nil)
	go func() {
		<-backend.started
		crossed.Store(true)
		close(backend.release)
	}()
	// Store the first report for tomorrow before the project query. The
	// initial job aggregation is still restricted to yesterday.
	putFreshJob(t, db, "new", "first", after, 2)
	got := readFreshTotals(t, s)
	if got.Last30.To != date(after) || got.Since.To != date(after) || got.Last30.Jobs != 2 ||
		got.Since.Checks != 3 || got.Last30.Projects == nil || *got.Last30.Projects != 2 {
		t.Fatalf("mixed UTC windows: %+v", got)
	}
}

type waitingContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *waitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestCountStartsAfterCaller(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	putFreshJob(t, db, "old", "project", now, 1)
	if err := db.MarkLaunch(context.Background(), store.CI, date(now)); err != nil {
		t.Fatal(err)
	}
	backend := &blockedProjects{Store: db, started: make(chan struct{}), release: make(chan struct{})}
	s := New(backend, func() time.Time { return now }, nil)
	var permits atomic.Int64
	allow := func() bool { permits.Add(1); return true }
	type result struct {
		body []byte
		err  error
	}
	out := make(chan result, 3)
	go func() { body, err := s.Totals(context.Background(), true, allow); out <- result{body, err} }()
	<-backend.started
	putFreshJob(t, db, "old", "project", now, 5)
	putFreshJob(t, db, "new", "project", now, 2)
	for range 2 {
		ctx := &waitingContext{Context: context.Background(), waiting: make(chan struct{})}
		go func() { body, err := s.Totals(ctx, true, allow); out <- result{body, err} }()
		<-ctx.waiting
	}
	close(backend.release)
	var first, second result
	first = <-out
	second = <-out
	third := <-out
	if first.err != nil || second.err != nil || third.err != nil {
		t.Fatalf("errors: %v %v %v", first.err, second.err, third.err)
	}
	// Completion order of the old and queued waves is not guaranteed.
	var oldCount, freshCount int
	var freshBody []byte
	for _, r := range []result{first, second, third} {
		var parsed Response
		if err := json.Unmarshal(r.body, &parsed); err != nil {
			t.Fatal(err)
		}
		switch {
		case parsed.Last30.Jobs == 1 && parsed.Last30.Metrics.Checks == 1:
			oldCount++
		case parsed.Last30.Jobs == 2 && parsed.Last30.Metrics.Checks == 7 && parsed.Since.Jobs == 2 && parsed.Since.Metrics.Checks == 7:
			freshCount++
			if freshBody != nil && !bytes.Equal(freshBody, r.body) {
				t.Fatal("queued wave returned different results")
			}
			freshBody = r.body
		default:
			t.Fatalf("unexpected totals: %+v", parsed)
		}
	}
	if oldCount != 1 || freshCount != 2 || permits.Load() != 2 || backend.calls.Load() != 2 {
		t.Fatalf("old=%d fresh=%d permits=%d counts=%d", oldCount, freshCount, permits.Load(), backend.calls.Load())
	}
}

type blockedBadgeSums struct {
	store.Store
	started chan struct{}
	release chan struct{}
	calls   atomic.Int64
}

// Sums reads first and blocks after, so the first read returns what the store
// held before the test replaced the job.
func (s *blockedBadgeSums) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	result, err := s.Store.Sums(ctx, f)
	if s.calls.Add(1) == 1 {
		close(s.started)
		select {
		case <-s.release:
		case <-ctx.Done():
			return store.Sums{}, ctx.Err()
		}
	}
	return result, err
}

func TestBadgeCountStartsAfterReplacement(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	putBadgeJob(t, db, "job", "project", now, 60_000)
	backend := &blockedBadgeSums{Store: db, started: make(chan struct{}), release: make(chan struct{})}
	s := New(backend, func() time.Time { return now }, nil)
	type result struct {
		badge Badge
		err   error
	}
	out := make(chan result, 2)
	var permits atomic.Int64
	allow := func() bool { permits.Add(1); return true }
	go func() { badge, err := s.Badge(context.Background(), "project", true, allow); out <- result{badge, err} }()
	<-backend.started
	putBadgeJob(t, db, "job", "project", now, 120_000)
	ctx := &waitingContext{Context: context.Background(), waiting: make(chan struct{})}
	go func() { badge, err := s.Badge(ctx, "project", true, allow); out <- result{badge, err} }()
	<-ctx.waiting
	close(backend.release)
	before := wantBadge(t, new(int64(60_000)))
	for range 2 {
		got := <-out
		if got.err != nil {
			t.Fatal(got.err)
		}
		if !bytes.Equal(got.badge.SVG, before) {
			t.Fatalf("badge=%s", got.badge.SVG)
		}
	}
	if permits.Load() != 1 || backend.calls.Load() != 1 {
		t.Fatalf("permits=%d calls=%d", permits.Load(), backend.calls.Load())
	}
}

type blockedFailure struct {
	store.Store
	started chan struct{}
	release chan struct{}
	calls   atomic.Int64
}

func (s *blockedFailure) Launch(ctx context.Context) (string, string, error) {
	s.calls.Add(1)
	close(s.started)
	select {
	case <-s.release:
		return "", "", store.ErrUnavailable
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

func TestFailedCountRejectsPendingWave(t *testing.T) {
	db := &blockedFailure{Store: memory.New(), started: make(chan struct{}), release: make(chan struct{})}
	s := New(db, nil, nil)
	var permits atomic.Int64
	allow := func() bool { permits.Add(1); return true }
	out := make(chan error, 2)
	go func() { _, err := s.Totals(context.Background(), true, allow); out <- err }()
	<-db.started
	ctx := &waitingContext{Context: context.Background(), waiting: make(chan struct{})}
	go func() { _, err := s.Totals(ctx, true, allow); out <- err }()
	<-ctx.waiting
	close(db.release)
	for range 2 {
		if err := <-out; !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("count error=%v", err)
		}
	}
	if _, err := s.Totals(context.Background(), true, allow); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("backoff=%v", err)
	}
	if db.calls.Load() != 1 || permits.Load() != 2 {
		t.Fatalf("calls=%d permits=%d", db.calls.Load(), permits.Load())
	}
}
