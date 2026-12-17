package totals

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type countedStore struct {
	store.Store
	queries, docs, transactions                                     int
	ciChunks, devChunks, splitCounts, firstDayQueries, otherQueries int
}

type countedTx struct {
	store.Tx
	parent *countedStore
}

func (tx countedTx) HasDay(from, to string) (bool, error) {
	tx.parent.queries++
	tx.parent.otherQueries++
	return tx.Tx.HasDay(from, to)
}

func (s *countedStore) Update(ctx context.Context, fn func(store.Tx) error) error {
	s.transactions++
	return s.Store.Update(ctx, func(tx store.Tx) error { return fn(countedTx{tx, s}) })
}

func (s *countedStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	for n := len(f.Days); n > 0; n -= 15 {
		s.queries += 5
		if f.PKey == "" && f.Source == store.CI {
			s.ciChunks++
			s.queries += 2 // timed and work CI sums share the same transaction and chunk
		} else {
			s.devChunks++
		}
		if f.PKey == "" && n > 12 {
			s.queries++ // only the global count of jobs with skips needs a split
			s.splitCounts++
		}
	}
	return s.Store.Aggregate(ctx, f)
}

func (s *countedStore) ProjectsSince(ctx context.Context, day string) (int64, error) {
	s.queries++
	s.otherQueries++
	return s.Store.ProjectsSince(ctx, day)
}

func (s *countedStore) Launch(ctx context.Context) (string, string, error) {
	s.docs++
	return s.Store.Launch(ctx)
}

func (s *countedStore) Checkpoint(ctx context.Context) (store.Checkpoint, bool, error) {
	s.docs++
	return s.Store.Checkpoint(ctx)
}

func (s *countedStore) FirstDay(ctx context.Context, source store.Source, from, to string) (string, bool, error) {
	s.queries += 2 // one earliest-day query per established value
	s.firstDayQueries += 2
	day, found, err := s.Store.FirstDay(ctx, source, from, to)
	if found {
		s.docs++
	}
	return day, found, err
}

func (s *countedStore) Days(ctx context.Context, from, to string) ([]store.Day, error) {
	d, err := s.Store.Days(ctx, from, to)
	s.docs += len(d)
	return d, err
}

func sampleDay(day string) store.Day {
	return store.Day{Date: day, CI: store.Agg{Jobs: 1, JobsSkipping: 1, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 100, LargestSavedMS: 100}}, Dev: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 50, LargestSavedMS: 50}}
}

func seedHistory(t *testing.T, history int, now time.Time) *memory.Store {
	t.Helper()
	ctx := context.Background()
	db := memory.New()
	today := midnight(now)
	first := today.AddDate(0, 0, -history-4)
	if _, err := store.Init(ctx, db, date(first.AddDate(0, 0, -1))); err != nil {
		t.Fatal(err)
	}
	for i := range history {
		if _, err := store.Fold(ctx, db, sampleDay(date(first.AddDate(0, 0, i)))); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.MarkLaunch(ctx, store.CI, date(first)); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.Developer, date(first)); err != nil {
		t.Fatal(err)
	}
	err := db.Update(ctx, func(tx store.Tx) error {
		for i := 0; i < 5; i++ {
			day := date(today.AddDate(0, 0, i-4))
			for _, source := range []store.Source{store.CI, store.Developer} {
				c := schema.Counters{Checks: 1, Skipped: 1, SavedMS: 100, LargestSavedMS: 100}
				if source == store.Developer {
					c.SavedMS = 50
					c.LargestSavedMS = 50
				}
				j := store.Job{ID: fmt.Sprintf("%s-%d", source, i), PKey: "project", Source: source, Day: day, Established: true, Seq: 1, AcceptedAt: now, Counters: c}
				if err := tx.PutJob(j); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func bruteCounts(history int, now time.Time) (int64, int64) {
	today := midnight(now)
	first := today.AddDate(0, 0, -history-4)
	cutoff := today.AddDate(0, 0, -29)
	var window, all int64
	for i := range history + 5 {
		day := first.AddDate(0, 0, i)
		all++
		if !day.Before(cutoff) && !day.After(today) {
			window++
		}
	}
	return window, all
}

func TestRefreshCostDoesNotGrowWithHistory(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for _, history := range []int{40, 800} {
		t.Run(fmt.Sprint(history), func(t *testing.T) {
			db := seedHistory(t, history, now)
			wantWindow, wantAll := bruteCounts(history, now)
			for refresh := range 2 {
				counted := &countedStore{Store: db}
				payload, err := New(counted, func() time.Time { return now }, nil).Totals(context.Background(), true, func() bool { return true })
				if err != nil {
					t.Fatal(err)
				}
				var result Response
				if err := json.Unmarshal(payload, &result); err != nil {
					t.Fatal(err)
				}
				if result.Last30.Jobs != wantWindow || result.Last30.Checks != wantWindow || result.Last30.Developer.Checks != wantWindow || result.Since.Jobs != wantAll || result.Since.Developer.Checks != wantAll {
					t.Fatalf("refresh=%d result=%+v", refresh, result)
				}
				if counted.queries > 58 || counted.transactions > 3 || counted.docs > 29 {
					t.Fatalf("queries=%d transactions=%d docs=%d", counted.queries, counted.transactions, counted.docs)
				}
			}
		})
	}
}

func TestLongGapSkipsExpiredHistory(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	db := memory.New()
	today := midnight(now)
	old := date(today.AddDate(0, 0, -800))
	if _, err := store.Init(ctx, db, old); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.CI, old); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(ctx, func(tx store.Tx) error {
		for i := range 35 {
			day := date(today.AddDate(0, 0, i-34))
			j := store.Job{ID: fmt.Sprint(i), PKey: "project", Source: store.CI, Day: day, Established: true, Seq: 1, AcceptedAt: now, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 100, LargestSavedMS: 100}}
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	counted := &countedStore{Store: db}
	payload, err := New(counted, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var result Response
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	cp, ok, err := db.Checkpoint(ctx)
	if err != nil || !ok || cp.Through != date(today.AddDate(0, 0, -35)) || cp.Folded != 0 || cp.Unverified != 765 {
		t.Fatalf("checkpoint=%+v err=%v", cp, err)
	}
	if result.Last30.Jobs != 30 || result.Since.Jobs != 35 || result.Since.Complete || result.Since.PendingDays != 0 {
		t.Fatalf("result=%+v", result)
	}
	if counted.queries > 58 || counted.transactions > 3 {
		t.Fatalf("queries=%d transactions=%d", counted.queries, counted.transactions)
	}
}

func TestTwoServicesShareFoldSafely(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db := seedHistory(t, 40, now)
	var wg sync.WaitGroup
	type result struct {
		body []byte
		err  error
	}
	out := make(chan result, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := New(db, func() time.Time { return now }, nil).Totals(context.Background(), true, func() bool { return true })
			out <- result{b, err}
		}()
	}
	wg.Wait()
	close(out)
	for item := range out {
		if item.err != nil {
			t.Fatal(item.err)
		}
		var r Response
		if err := json.Unmarshal(item.body, &r); err != nil {
			t.Fatal(err)
		}
		if r.Last30.Jobs != 30 || r.Since.Jobs != 45 {
			t.Fatalf("result=%+v", r)
		}
	}
}
