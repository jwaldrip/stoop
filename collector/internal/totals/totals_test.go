package totals

import (
	"context"
	"errors"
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
	s := New(memory.New(), func() time.Time { return now })
	calls := 0
	allow := func() bool { calls++; return calls == 1 }
	first, err := s.Totals(context.Background(), allow)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Totals(context.Background(), allow)
	if err != nil || string(first) != string(second) || calls != 1 {
		t.Fatal("cache miss before expiry")
	}
	now = now.Add(11 * time.Minute)
	if _, err = s.Totals(context.Background(), allow); !errors.Is(err, ErrRate) {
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
	service := New(db, func() time.Time { return now })
	for range 2 {
		if _, err := service.Totals(context.Background(), func() bool { return true }); !errors.Is(err, store.ErrUnavailable) {
			t.Fatalf("refresh=%v", err)
		}
	}
	if db.calls != 1 {
		t.Fatalf("calls=%d", db.calls)
	}
	now = now.Add(time.Minute)
	if _, err := service.Totals(context.Background(), func() bool { return true }); !errors.Is(err, store.ErrUnavailable) || db.calls != 2 {
		t.Fatalf("retry=%v calls=%d", err, db.calls)
	}
}
