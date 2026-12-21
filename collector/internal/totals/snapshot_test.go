package totals

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

// snapshotStore knows two projects: "known", which has saved savedMS in one CI
// job, and "empty", which has no jobs. calls counts badge reads (Sums).
type snapshotStore struct {
	store.Store
	lookups  atomic.Int64
	calls    atomic.Int64
	savedMS  atomic.Int64
	fail     atomic.Bool
	failSums atomic.Bool
}

func (s *snapshotStore) HasProject(ctx context.Context, id string) (bool, error) {
	s.lookups.Add(1)
	if s.fail.Load() {
		return false, store.ErrUnavailable
	}
	return id == "known" || id == "empty", nil
}

func (s *snapshotStore) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	s.calls.Add(1)
	if s.fail.Load() || s.failSums.Load() {
		return store.Sums{}, store.ErrUnavailable
	}
	if f.PKey == "known" && f.Source == store.CI {
		return store.Sums{Jobs: 1, SavedMS: s.savedMS.Load()}, nil
	}
	return store.Sums{}, nil
}

func TestBadgeCacheAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	backend := &snapshotStore{Store: memory.New()}
	backend.savedMS.Store(120_000)
	denied := []string{"denied"}
	s := New(backend, func() time.Time { return now }, denied)
	denied[0] = "known"
	var permits int
	allow := func() bool { permits++; return true }
	known, err := s.Badge(ctx, "known", true, allow)
	if err != nil {
		t.Fatal(err)
	}
	if want := wantBadge(t, new(int64(120_000))); !bytes.Equal(known.SVG, want) {
		t.Fatalf("known: %s", known.SVG)
	}
	empty, err := s.Badge(ctx, "empty", true, allow)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := s.Badge(ctx, "unknown", true, allow)
	if err != nil || !bytes.Equal(empty.SVG, unknown.SVG) || !bytes.Equal(empty.SVG, wantBadge(t, nil)) {
		t.Fatalf("empty and unknown differ: %v", err)
	}
	blocked, err := s.Badge(ctx, "denied", true, allow)
	if err != nil || !bytes.Equal(empty.SVG, blocked.SVG) {
		t.Fatalf("denied differs: %v", err)
	}
	if _, err = s.Badge(ctx, "unknown", true, allow); err != nil {
		t.Fatal(err)
	}
	if backend.lookups.Load() != 3 || backend.calls.Load() != 2 || permits != 3 {
		t.Fatalf("lookups=%d sums=%d permits=%d", backend.lookups.Load(), backend.calls.Load(), permits)
	}
	if _, err := s.Badge(ctx, "known", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := s.Badge(ctx, "new", true, func() bool { return false }); !errors.Is(err, ErrRate) {
		t.Fatalf("rate: %v", err)
	}
	if _, err := s.Badge(ctx, "new", true, nil); !errors.Is(err, ErrRate) {
		t.Fatalf("missing public refresh gate: %v", err)
	}
	if _, err := s.ClaimSnapshot(ctx, "known", false); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled cached claim: %v", err)
	}
	if snapshot, err := s.ClaimSnapshot(ctx, "denied", true); err != nil || snapshot != (BadgeSnapshot{}) {
		t.Fatalf("denied claim snapshot=%+v err=%v", snapshot, err)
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
	backend.savedMS.Store(180_000)
	refreshed, err := s.Badge(ctx, "known", true, allow)
	if err != nil || !bytes.Equal(refreshed.SVG, wantBadge(t, new(int64(180_000)))) || backend.lookups.Load() != 5 || backend.calls.Load() != 3 {
		t.Fatalf("refresh lookups=%d sums=%d err=%v", backend.lookups.Load(), backend.calls.Load(), err)
	}
	now = now.Add(time.Minute)
	backend.failSums.Store(true)
	for range 2 {
		if _, err := s.Badge(ctx, "known", true, allow); !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("sums failure: %v", err)
		}
	}
	if backend.lookups.Load() != 6 || backend.calls.Load() != 4 {
		t.Fatalf("sums backoff lookups=%d sums=%d", backend.lookups.Load(), backend.calls.Load())
	}
	backend.failSums.Store(false)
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
		t.Fatalf("lookups=%d sums=%d", backend.lookups.Load(), backend.calls.Load())
	}
	now = now.Add(time.Minute)
	if _, err := s.Badge(ctx, "after-expiry", true, allow); err != nil {
		t.Fatal(err)
	}
	if len(s.badges) != 1 {
		t.Fatalf("expired entries retained: %d", len(s.badges))
	}
}
