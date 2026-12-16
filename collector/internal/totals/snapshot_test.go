package totals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type snapshotStore struct {
	store.Store
	lookups       atomic.Int64
	calls         atomic.Int64
	fail          atomic.Bool
	failAggregate atomic.Bool
}

func (s *snapshotStore) HasProject(ctx context.Context, id string) (bool, error) {
	s.lookups.Add(1)
	if s.fail.Load() {
		return false, store.ErrUnavailable
	}
	return id == "known" || id == "empty", nil
}

func (s *snapshotStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	s.calls.Add(1)
	if s.fail.Load() || s.failAggregate.Load() {
		return store.Agg{}, store.ErrUnavailable
	}
	if f.PKey == "known" && f.Source == store.CI {
		return store.Agg{Jobs: 1, Counters: schema.Counters{Checks: 2, SavedMS: 120000}}, nil
	}
	return store.Agg{}, nil
}

func TestBadgeCacheAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	backend := &snapshotStore{Store: memory.New()}
	denied := []string{"denied"}
	s := New(backend, func() time.Time { return now }, denied)
	denied[0] = "known"
	var permits int
	allow := func() bool { permits++; return true }
	known, err := s.Badge(ctx, "known", true, allow)
	if err != nil {
		t.Fatal(err)
	}
	var parsed badgeResponse
	if err := json.Unmarshal(known.JSON, &parsed); err != nil || parsed.Last30.Jobs != 1 {
		t.Fatalf("known: %+v %v", parsed, err)
	}
	empty, err := s.Badge(ctx, "empty", true, allow)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := s.Badge(ctx, "unknown", true, allow)
	if err != nil || !bytes.Equal(empty.JSON, unknown.JSON) || !bytes.Equal(empty.SVG, unknown.SVG) {
		t.Fatalf("empty and unknown differ: %v", err)
	}
	blocked, err := s.Badge(ctx, "denied", true, allow)
	if err != nil || !bytes.Equal(empty.JSON, blocked.JSON) || !bytes.Equal(empty.SVG, blocked.SVG) {
		t.Fatalf("denied differs: %v", err)
	}
	if _, err = s.Badge(ctx, "unknown", true, allow); err != nil {
		t.Fatal(err)
	}
	if backend.lookups.Load() != 3 || backend.calls.Load() != 4 || permits != 3 {
		t.Fatalf("lookups=%d aggregates=%d permits=%d", backend.lookups.Load(), backend.calls.Load(), permits)
	}
	if _, err := s.Badge(ctx, "known", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := s.Badge(ctx, "new", true, func() bool { return false }); !errors.Is(err, ErrRate) {
		t.Fatalf("rate: %v", err)
	}
	now = now.Add(time.Minute)
	backend.fail.Store(true)
	for range 2 {
		if _, err := s.Badge(ctx, "known", true, allow); !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("failure: %v", err)
		}
	}
	if backend.lookups.Load() != 4 || permits != 4 {
		t.Fatalf("backoff lookups=%d permits=%d", backend.lookups.Load(), permits)
	}
	if _, err := s.Badge(ctx, "known", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled backoff: %v", err)
	}
	now = now.Add(time.Minute)
	backend.fail.Store(false)
	refreshed, err := s.Badge(ctx, "known", true, allow)
	if err != nil || bytes.Equal(refreshed.JSON, known.JSON) || backend.lookups.Load() != 5 || backend.calls.Load() != 6 {
		t.Fatalf("refresh lookups=%d aggregates=%d err=%v", backend.lookups.Load(), backend.calls.Load(), err)
	}
	now = now.Add(time.Minute)
	backend.failAggregate.Store(true)
	for range 2 {
		if _, err := s.Badge(ctx, "known", true, allow); !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("aggregate failure: %v", err)
		}
	}
	if backend.lookups.Load() != 6 || backend.calls.Load() != 7 {
		t.Fatalf("aggregate backoff lookups=%d aggregates=%d", backend.lookups.Load(), backend.calls.Load())
	}
	backend.failAggregate.Store(false)
	if _, err := s.Badge(ctx, "known", true, allow); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("failure was cached as a badge: %v", err)
	}
	if _, err := s.Badge(ctx, "another", true, allow); err != nil {
		t.Fatalf("one handle's failure blocked another: %v", err)
	}
	now = now.Add(time.Minute)
	if _, err := s.Badge(ctx, "known", true, allow); err != nil {
		t.Fatal(err)
	}
}

func TestBadgeCacheBoundedAndEvictsOldest(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	backend := &snapshotStore{Store: memory.New()}
	s := New(backend, func() time.Time { return now }, nil)
	allow := func() bool { return true }
	for i := 0; i <= maxBadgeEntries; i++ {
		if _, err := s.Badge(ctx, fmt.Sprint(i), true, allow); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.badges) != maxBadgeEntries {
		t.Fatalf("cache size=%d", len(s.badges))
	}
	if _, ok := s.badges["0"]; ok {
		t.Fatal("oldest entry retained")
	}
	if _, err := s.Badge(ctx, "0", true, allow); err != nil {
		t.Fatal(err)
	}
	if backend.lookups.Load() != maxBadgeEntries+2 || backend.calls.Load() != 0 {
		t.Fatalf("lookups=%d aggregates=%d", backend.lookups.Load(), backend.calls.Load())
	}
	now = now.Add(time.Minute)
	if _, err := s.Badge(ctx, "after-expiry", true, allow); err != nil {
		t.Fatal(err)
	}
	if len(s.badges) != 1 {
		t.Fatalf("expired entries retained: %d", len(s.badges))
	}
}
