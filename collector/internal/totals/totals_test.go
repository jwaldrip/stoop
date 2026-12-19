package totals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

func TestClampingKeepsNetBeforeClamping(t *testing.T) {
	var a accumulator
	if err := a.add(store.Agg{Counters: schema.Counters{SavedMS: maxSafe + 100, OverheadMS: maxSafe + 40}}); err != nil {
		t.Fatal(err)
	}
	result := a.metrics()
	if result.SavedMS != maxSafe || result.OverheadMS != maxSafe || result.NetSavedMS != 60 {
		t.Fatalf("result=%+v", result)
	}
	if err := a.add(store.Agg{Counters: schema.Counters{SavedMS: -1}}); !errors.Is(err, store.ErrBadDoc) {
		t.Fatal("negative counters accepted")
	}
}

func TestTimedMixedWindowsAndBadgeShape(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db := memory.New()
	old := date(now.AddDate(0, 0, -31))
	recent := date(now.AddDate(0, 0, -1))
	if err := db.MarkLaunch(ctx, store.CI, old); err != nil {
		t.Fatal(err)
	}
	err := db.Update(ctx, func(tx store.Tx) error {
		jobs := []store.Job{
			{ID: "old", Day: old, Source: store.CI, Established: true, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 10, LargestSavedMS: 10}, Timed: &store.Timed{Jobs: 1, Checks: 1, SavedMS: 10, BaselineMS: 20}},
			{ID: "recent", Day: recent, Source: store.CI, Established: true, Counters: schema.Counters{Checks: 1, OverheadMS: 30}, Timed: &store.Timed{Jobs: 1, Checks: 1, OverheadMS: 30, BaselineMS: 10}},
			{ID: "legacy", Day: recent, Source: store.CI, Established: true, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 90, LargestSavedMS: 90}},
		}
		for _, j := range jobs {
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, func() time.Time { return now }, nil)
	body, err := s.Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var result Response
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	if result.Last30.Jobs != 2 || *result.Last30.Timed != (Timed{Jobs: 1, Checks: 1, OverheadMS: 30, NetSavedMS: -30, BaselineMS: 10}) {
		t.Fatalf("last window: %+v", result.Last30)
	}
	if result.Since.Jobs != 3 || *result.Since.Timed != (Timed{Jobs: 2, Checks: 2, SavedMS: 10, OverheadMS: 30, NetSavedMS: -20, BaselineMS: 30}) {
		t.Fatalf("since window: %+v", result.Since)
	}
	// A second refresh reads a checkpoint created by the first one.
	body, err = s.Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var after Response
	if err := json.Unmarshal(body, &after); err != nil {
		t.Fatal(err)
	}
	if *after.Last30.Timed != *result.Last30.Timed || *after.Since.Timed != *result.Since.Timed {
		t.Fatalf("checkpoint changed timing: before=%+v after=%+v", result, after)
	}
	var a, dev accumulator
	badge, err := renderBadge(a.window("", "", nil, &dev), now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(badge.JSON, []byte(`"timed"`)) {
		t.Fatalf("badge exposed timing: %s", badge.JSON)
	}
}

func TestTimedTotalsRejectOverflowAndInvalidCoverage(t *testing.T) {
	var a accumulator
	tooLarge := maxSafe + 1
	v := store.Agg{
		Jobs:     1,
		Counters: schema.Counters{Checks: 1, SavedMS: tooLarge},
		Timed:    store.Timed{Jobs: 1, Checks: 1, SavedMS: tooLarge, BaselineMS: tooLarge},
	}
	if err := a.add(v); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("unsafe integer accepted: %v", err)
	}
	var b accumulator
	if err := b.add(store.Agg{Timed: store.Timed{BaselineMS: 1}}); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("zero-job timing accepted: %v", err)
	}
}

func TestEmptyTimingIsPresent(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	s := New(memory.New(), func() time.Time { return now }, nil)
	body, err := s.Totals(context.Background(), true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var result Response
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	if result.Last30.Timed == nil || *result.Last30.Timed != (Timed{}) ||
		result.Since.Timed == nil || *result.Since.Timed != (Timed{}) {
		t.Fatalf("empty timing: %s", body)
	}
}

func TestSuccessDoesNotDelayNextRead(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db := &readTrackedStore{Store: memory.New()}
	s := New(db, func() time.Time { return now }, nil)
	calls := 0
	allow := func() bool { calls++; return true }
	for range 2 {
		if _, err := s.Totals(context.Background(), true, allow); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || db.launches.Load() != 2 {
		t.Fatalf("permits=%d counts=%d", calls, db.launches.Load())
	}
	if _, err := s.Totals(context.Background(), true, func() bool { return false }); !errors.Is(err, ErrRate) {
		t.Fatalf("rate-limited read=%v", err)
	}
}

type failingRefresh struct {
	store.Store
	calls int
}

func (s *failingRefresh) Launch(context.Context) (string, string, error) {
	s.calls++
	return "", "", store.ErrUnavailable
}

func TestFailedRefreshHasMinimumInterval(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db := &failingRefresh{Store: memory.New()}
	service := New(db, func() time.Time { return now }, nil)
	for range 2 {
		if _, err := service.Totals(context.Background(), true, func() bool { return true }); !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("refresh=%v", err)
		}
	}
	if db.calls != 1 {
		t.Fatalf("calls=%d", db.calls)
	}
	now = now.Add(time.Minute)
	if _, err := service.Totals(context.Background(), true, func() bool { return true }); !errors.Is(err, store.ErrUnavailable) || db.calls != 2 {
		t.Fatalf("retry=%v calls=%d", err, db.calls)
	}
}

type readTrackedStore struct {
	store.Store
	launches   atomic.Int64
	aggregates atomic.Int64
}

func (s *readTrackedStore) Launch(ctx context.Context) (string, string, error) {
	s.launches.Add(1)
	return s.Store.Launch(ctx)
}

func (s *readTrackedStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	s.aggregates.Add(1)
	return s.Store.Aggregate(ctx, f)
}

func TestDisabledReadsNeverReachBackend(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC).Unix())
	db := &readTrackedStore{Store: memory.New()}
	if err := db.Update(context.Background(), func(tx store.Tx) error {
		return tx.PutProject(store.Project{ID: "badge"})
	}); err != nil {
		t.Fatal(err)
	}
	s := New(db, func() time.Time { return time.Unix(clock.Load(), 0) }, nil)
	var permits atomic.Int64
	allow := func() bool { permits.Add(1); return true }
	ctx := context.Background()

	if _, err := s.Totals(ctx, false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("cold totals: %v", err)
	}
	if _, err := s.Badge(ctx, "badge", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("cold badge: %v", err)
	}
	if db.launches.Load() != 0 || db.aggregates.Load() != 0 || permits.Load() != 0 {
		t.Fatal("disabled cold reads reached the backend or limiter")
	}

	if _, err := s.Totals(ctx, true, allow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Badge(ctx, "badge", true, allow); err != nil {
		t.Fatal(err)
	}
	launches, aggregates, allowed := db.launches.Load(), db.aggregates.Load(), permits.Load()
	if launches == 0 || aggregates == 0 || allowed != 2 {
		t.Fatalf("enabled reads did not count: launches=%d aggregates=%d permits=%d", launches, aggregates, allowed)
	}
	if _, err := s.Totals(ctx, false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled totals: %v", err)
	}
	if _, err := s.Badge(ctx, "badge", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled badge: %v", err)
	}
	if db.launches.Load() != launches || db.aggregates.Load() != aggregates || permits.Load() != allowed {
		t.Fatal("disabled reads reached the backend or limiter")
	}
}

func TestDisabledTotalsOverridesBackoff(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db := &failingRefresh{Store: memory.New()}
	s := New(db, func() time.Time { return now }, nil)
	calls := 0
	allow := func() bool { calls++; return true }
	if _, err := s.Totals(context.Background(), true, allow); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("initial refresh: %v", err)
	}
	if _, err := s.Totals(context.Background(), false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled during backoff: %v", err)
	}
	if db.calls != 1 || calls != 1 {
		t.Fatalf("disabled backoff reached backend or limiter: backend=%d permits=%d", db.calls, calls)
	}
}
