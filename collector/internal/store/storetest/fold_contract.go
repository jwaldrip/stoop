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

func foldDay(day string) store.Day {
	return store.Day{Date: day, CI: store.Agg{Jobs: 1, JobsSkipping: 1, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 10, LargestSavedMS: 10}}}
}

func runFoldContract(t *testing.T, s store.Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cp, ok, err := s.Checkpoint(ctx)
	if err != nil || !ok || cp.Through != "2026-12-01" || cp.Folded != 1 {
		t.Fatalf("checkpoint=%+v %v", cp, err)
	}
	var wg sync.WaitGroup
	out := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := store.Fold(ctx, s, foldDay("2026-12-02")); out <- err }()
	}
	wg.Wait()
	close(out)
	wins := 0
	for err := range out {
		if err == nil {
			wins++
		} else if !errors.Is(err, store.ErrExists) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("fold wins=%d", wins)
	}
	cp, ok, err = s.Checkpoint(ctx)
	if err != nil || !ok || cp.Folded != 2 {
		t.Fatalf("fold count=%+v %v", cp, err)
	}
	var mu sync.Mutex
	progress := make(chan struct{})
	out = make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			date := fmt.Sprintf("2026-12-%02d", i+3)
			for {
				mu.Lock()
				wait := progress
				mu.Unlock()
				_, err := store.Fold(ctx, s, foldDay(date))
				if err == nil {
					mu.Lock()
					close(progress)
					progress = make(chan struct{})
					mu.Unlock()
					out <- nil
					return
				}
				if !errors.Is(err, store.ErrOutOfOrder) {
					out <- err
					return
				}
				select {
				case <-wait:
				case <-ctx.Done():
					out <- ctx.Err()
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(out)
	for err := range out {
		if err != nil {
			t.Fatal(err)
		}
	}
	cp, ok, err = s.Checkpoint(ctx)
	if err != nil || !ok || cp.Through != "2026-12-10" || cp.Folded != 10 || cp.CI.Jobs != 10 || cp.CI.Counters.Checks != 10 || cp.CI.Counters.SavedMS != 90 {
		t.Fatalf("checkpoint=%+v %v", cp, err)
	}
	before := cp
	if _, err := store.Fold(ctx, s, foldDay("2026-12-12")); !errors.Is(err, store.ErrOutOfOrder) {
		t.Fatalf("out of order=%v", err)
	}
	bad := foldDay("2026-12-11")
	bad.CI.Counters.Checks = -1
	if _, err := store.Fold(ctx, s, bad); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("invalid day=%v", err)
	}
	cp, _, err = s.Checkpoint(ctx)
	if err != nil || cp != before {
		t.Fatal("refusal changed checkpoint")
	}
	if _, err := s.Days(ctx, "2026-11-01", "2026-12-01"); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("31-day range=%v", err)
	}
	err = s.Update(ctx, func(tx store.Tx) error {
		if err := tx.PutCheckpoint(cp); err != nil {
			return err
		}
		_, _, err := tx.Day("2026-12-11")
		return err
	})
	if !errors.Is(err, store.ErrReadAfterWrite) {
		t.Fatalf("read after write=%v", err)
	}
	err = s.Update(ctx, func(tx store.Tx) error { return tx.PutDay(foldDay("2026-12-11")) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Fold(ctx, s, foldDay("2026-12-11")); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("orphan day=%v", err)
	}
	cp, _, err = s.Checkpoint(ctx)
	if err != nil || cp != before {
		t.Fatal("orphan refusal changed checkpoint")
	}
	if _, err := store.Advance(ctx, s, "2026-12-13", store.Day{Date: "2026-12-12"}, "2026-12-31"); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("orphan skipped by recovery=%v", err)
	}
}
