package totals

import (
	"bytes"
	"context"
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

func TestCacheOnlyConsumesLimitOnMiss(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	s := New(memory.New(), func() time.Time { return now }, nil)
	calls := 0
	allow := func() bool { calls++; return calls == 1 }
	first, err := s.Totals(context.Background(), true, allow)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Totals(context.Background(), true, allow)
	if err != nil || string(first) != string(second) || calls != 1 {
		t.Fatal("cache miss before expiry")
	}
	now = now.Add(11 * time.Minute)
	if _, err = s.Totals(context.Background(), true, allow); !errors.Is(err, ErrRate) {
		t.Fatalf("expired result=%v", err)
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

func TestDisabledReadsServeOnlyFreshCache(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC).Unix())
	db := &readTrackedStore{Store: memory.New()}
	s := New(db, func() time.Time { return time.Unix(clock.Load(), 0) }, []string{"badge"})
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

	total, err := s.Totals(ctx, true, allow)
	if err != nil {
		t.Fatal(err)
	}
	badge, err := s.Badge(ctx, "badge", true, allow)
	if err != nil {
		t.Fatal(err)
	}
	launches, aggregates, allowed := db.launches.Load(), db.aggregates.Load(), permits.Load()
	if launches == 0 || aggregates == 0 || allowed != 2 {
		t.Fatalf("enabled reads did not populate caches: launches=%d aggregates=%d permits=%d", launches, aggregates, allowed)
	}
	cachedTotal, err := s.Totals(ctx, false, allow)
	if err != nil || !bytes.Equal(cachedTotal, total) {
		t.Fatalf("warm totals: %v", err)
	}
	cachedBadge, err := s.Badge(ctx, "badge", false, allow)
	if err != nil || !bytes.Equal(cachedBadge.JSON, badge.JSON) || !bytes.Equal(cachedBadge.SVG, badge.SVG) {
		t.Fatalf("warm badge: %v", err)
	}
	clock.Add(int64(cacheLife.Seconds()))
	if _, err := s.Totals(ctx, false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expired totals: %v", err)
	}
	if _, err := s.Badge(ctx, "badge", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expired badge: %v", err)
	}
	if db.launches.Load() != launches || db.aggregates.Load() != aggregates || permits.Load() != allowed {
		t.Fatal("disabled warm or expired reads reached the backend or limiter")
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
