package totals

import (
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

func TestRetainedExpiredJobsAreRecoveredAndDisclosed(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	today := midnight(now)
	ctx := context.Background()
	db := memory.New()
	old := date(today.AddDate(0, 0, -800))
	if _, err := store.Init(ctx, db, old); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.CI, old); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.Developer, old); err != nil {
		t.Fatal(err)
	}
	err := db.Update(ctx, func(tx store.Tx) error {
		for i, daysAgo := range append([]int{50, 40}, func() []int {
			d := make([]int, 35)
			for i := range d {
				d[i] = i
			}
			return d
		}()...) {
			j := store.Job{ID: fmt.Sprint(i), PKey: "project", Source: store.CI, Day: date(today.AddDate(0, 0, -daysAgo)), Established: true, Seq: 1, AcceptedAt: now, Counters: schema.Counters{Checks: 1}}
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		for i, daysAgo := range []int{50, 40} {
			j := store.Job{ID: fmt.Sprintf("dev-%d", i), PKey: "project", Source: store.Developer, Day: date(today.AddDate(0, 0, -daysAgo)), Established: true, Seq: 1, AcceptedAt: now, Counters: schema.Counters{Checks: 1}}
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int64{36, 37, 37} {
		counted := &countedStore{Store: db}
		body, err := New(counted, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		var response Response
		if err := json.Unmarshal(body, &response); err != nil {
			t.Fatal(err)
		}
		if response.Since.Jobs != want || response.Last30.Jobs != 30 || response.Since.Complete {
			t.Fatalf("refresh=%d response=%+v", i, response)
		}
		if response.Since.Developer.Checks != int64(min(i+1, 2)) {
			t.Fatalf("developer recovery=%+v", response.Since)
		}
		if i < 2 && response.Since.PendingDays == 0 {
			t.Fatalf("pending missing: %+v", response.Since)
		}
		if i == 2 && (response.Since.PendingDays != 0 || response.Since.UnverifiedDays != 765) {
			t.Fatalf("gap disclosure=%+v", response.Since)
		}
		if counted.queries != counted.ciChunks*7+counted.devChunks*5+counted.splitCounts+counted.firstDayQueries+counted.otherQueries {
			t.Fatalf("query model did not account for every query: %+v", counted)
		}
		if counted.queries > 58 || counted.transactions > 3 {
			t.Fatalf("queries=%d transactions=%d", counted.queries, counted.transactions)
		}
	}
}

type cutoffStore struct {
	store.Store
	now     *atomic.Int64
	advance time.Time
}

func (s *cutoffStore) Checkpoint(ctx context.Context) (store.Checkpoint, bool, error) {
	cp, ok, err := s.Store.Checkpoint(ctx)
	s.now.Store(s.advance.UnixNano())
	return cp, ok, err
}

func TestCheckpointValidatedAfterGraceAdvances(t *testing.T) {
	ctx := context.Background()
	db := memory.New()
	day := "2026-11-29"
	if _, err := store.Init(ctx, db, day); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.CI, "2026-11-25"); err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 12, 2, 0, 0, 59, 0, time.UTC)
	after := before.Add(2 * time.Second)
	var clock atomic.Int64
	clock.Store(before.UnixNano())
	backend := &cutoffStore{Store: db, now: &clock, advance: after}
	body, err := New(backend, func() time.Time { return time.Unix(0, clock.Load()) }, nil).Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var response Response
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	if response.AsOf != after.Format(time.RFC3339) {
		t.Fatalf("as_of=%s", response.AsOf)
	}
}

func TestTTLEdgeDisclosesLateRecovery(t *testing.T) {
	for _, tc := range []struct {
		second int
		late   bool
	}{{59, false}, {30, true}} {
		minute := 58
		if tc.late {
			minute = 59
		}
		now := time.Date(2026, 12, 2, 23, minute, tc.second, 0, time.UTC)
		db := memory.New()
		ctx := context.Background()
		if _, err := store.Init(ctx, db, "2026-10-28"); err != nil {
			t.Fatal(err)
		}
		if err := db.MarkLaunch(ctx, store.CI, "2026-10-28"); err != nil {
			t.Fatal(err)
		}
		if err := db.Update(ctx, func(tx store.Tx) error {
			return tx.PutJob(store.Job{ID: "ttl-edge", PKey: "project", Source: store.CI, Day: "2026-10-29", Established: true, Counters: schema.Counters{Checks: 1}})
		}); err != nil {
			t.Fatal(err)
		}
		body, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		var out Response
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		cp, _, err := db.Checkpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if tc.late && (cp.Unverified != 1 || out.Since.Complete || out.Since.Jobs != 1) {
			t.Fatalf("late=%+v %+v", cp, out.Since)
		}
		if !tc.late && (cp.Unverified != 0 || cp.Folded != 2 || !out.Since.Complete) {
			t.Fatalf("safe=%+v %+v", cp, out.Since)
		}
	}
}

func TestSinceLaunchUsesEarlierSource(t *testing.T) {
	ctx := context.Background()
	db := memory.New()
	if err := db.MarkLaunch(ctx, store.CI, "2026-11-27"); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.Developer, "2026-11-20"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	body, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if r.Since.From != "2026-11-20" {
		t.Fatalf("from=%q", r.Since.From)
	}
}

func TestRecoveryCountsOnlyFromLaunch(t *testing.T) {
	ctx := context.Background()
	db := memory.New()
	launch := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := db.MarkLaunch(ctx, store.CI, date(launch)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset     int
		unverified int64
		complete   bool
	}{
		{0, 0, true}, {33, 0, true}, {34, 0, true}, {35, 1, false},
	} {
		now := launch.AddDate(0, 0, tc.offset)
		body, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		var out Response
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		cp, _, err := db.Checkpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if cp.Unverified != tc.unverified || out.Since.UnverifiedDays != tc.unverified || out.Since.Complete != tc.complete || out.Since.PendingDays != 0 || out.Since.CompleteFrom < out.Since.From {
			t.Fatalf("offset=%d checkpoint=%+v since=%+v", tc.offset, cp, out.Since)
		}
	}
}

func TestPendingExcludesPrelaunchDays(t *testing.T) {
	ctx := context.Background()
	db := memory.New()
	if err := db.MarkLaunch(ctx, store.CI, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Init(ctx, db, "2025-12-20"); err != nil {
		t.Fatal(err)
	}
	err := db.Update(ctx, func(tx store.Tx) error {
		return tx.PutJob(store.Job{ID: "old", PKey: "p", Source: store.CI, Day: "2026-01-01", Established: true, Counters: schema.Counters{Checks: 1}})
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	body, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var out Response
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Since.UnverifiedDays != 2 || out.Since.PendingDays != 4 || out.Since.CompleteFrom != "2026-01-07" {
		t.Fatalf("since=%+v", out.Since)
	}
}

func TestTotalsRejectsImpossibleCheckpointCounts(t *testing.T) {
	for _, n := range []int64{3, 9_007_199_254_740_992} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			ctx := context.Background()
			db := memory.New()
			if err := db.MarkLaunch(ctx, store.CI, "2026-01-01"); err != nil {
				t.Fatal(err)
			}
			cp := store.Checkpoint{Through: "2026-01-02", UnverifiedThrough: "2026-01-02", Unverified: n}
			if err := db.Update(ctx, func(tx store.Tx) error { return tx.PutCheckpoint(cp) }); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 1, 6, 12, 0, 0, 0, time.UTC)
			if _, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true }); !errors.Is(err, store.ErrBadDoc) {
				t.Fatalf("count %d accepted: %v", n, err)
			}
		})
	}
}
