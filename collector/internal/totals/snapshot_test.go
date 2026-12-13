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

type snapshotStore struct {
	store.Store
	calls atomic.Int64
	fail  atomic.Bool
}

func (s *snapshotStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	s.calls.Add(1)
	if s.fail.Load() {
		return store.Agg{}, store.ErrUnavailable
	}
	if f.PKey == "known" && f.Source == store.CI {
		return store.Agg{Jobs: 1, Counters: schema.Counters{Checks: 2, SavedMS: 120000}}, nil
	}
	return store.Agg{}, nil
}

func TestBadgeSnapshotRefreshAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	backend := &snapshotStore{Store: memory.New()}
	handles := []string{"known", "empty"}
	s := New(backend, func() time.Time { return now }, handles)
	handles[0] = "revoked-by-caller-mutation"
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
	unknown, err := s.Badge(ctx, "unknown", false, allow)
	if err != nil || !bytes.Equal(empty.JSON, unknown.JSON) || !bytes.Equal(empty.SVG, unknown.SVG) {
		t.Fatalf("empty and unknown differ: %v", err)
	}
	if backend.calls.Load() != 4 || permits != 1 {
		t.Fatalf("calls=%d permits=%d", backend.calls.Load(), permits)
	}

	now = now.Add(cacheLife)
	if _, err := s.Badge(ctx, "known", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled stale: %v", err)
	}
	if _, err := s.Badge(ctx, "unknown", true, func() bool { return false }); !errors.Is(err, ErrRate) {
		t.Fatalf("rate limit: %v", err)
	}
	backend.fail.Store(true)
	for _, id := range []string{"known", "empty", "unknown"} {
		if _, err := s.Badge(ctx, id, true, allow); !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if backend.calls.Load() != 5 || permits != 2 {
		t.Fatalf("failure throttle calls=%d permits=%d", backend.calls.Load(), permits)
	}
	if _, err := s.Badge(ctx, "known", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled backoff: %v", err)
	}
	now = now.Add(time.Minute)
	backend.fail.Store(false)
	refreshed, err := s.Badge(ctx, "known", true, allow)
	if err != nil || bytes.Equal(refreshed.JSON, known.JSON) || backend.calls.Load() != 9 || permits != 3 {
		t.Fatalf("refresh calls=%d permits=%d err=%v", backend.calls.Load(), permits, err)
	}

	revoked := New(backend, func() time.Time { return now }, []string{"empty"})
	removed, err := revoked.Badge(ctx, "known", true, allow)
	if err != nil {
		t.Fatal(err)
	}
	other, err := revoked.Badge(ctx, "empty", true, allow)
	if err != nil || !bytes.Equal(removed.JSON, other.JSON) || !bytes.Equal(removed.SVG, other.SVG) {
		t.Fatalf("revoked handle disclosed: %v", err)
	}
	if backend.calls.Load() != 11 {
		t.Fatalf("revoked handle reached store: calls=%d", backend.calls.Load())
	}
}

func TestBadgeSnapshotRejectsUnboundedHandles(t *testing.T) {
	for _, handles := range [][]string{{"a", "b", "c", "d", "e"}, {"a", "a"}, {""}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("accepted %v", handles)
				}
			}()
			New(memory.New(), nil, handles)
		}()
	}
}
