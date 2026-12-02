package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

func Recovery(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.MarkLaunch(ctx, store.CI, "2026-09-01"); err != nil {
		t.Fatal(err)
	}
	cp, err := store.Init(ctx, s, "2026-08-31")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Init(ctx, s, "2026-08-30"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("init=%v", err)
	}
	d := store.Day{Date: "2026-09-10", CI: store.Agg{Jobs: 2, Counters: schema.Counters{Checks: 2}}}
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := store.Advance(ctx, s, "2026-09-05", d, "2026-09-20"); results <- e }()
	}
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else if !errors.Is(e, store.ErrExists) {
			t.Fatal(e)
		}
	}
	if wins != 1 {
		t.Fatalf("wins=%d", wins)
	}
	cp, _, err = s.Checkpoint(ctx)
	if err != nil || cp.Through != "2026-09-10" || cp.CI.Jobs != 2 || cp.Unverified != 10 || cp.UnverifiedThrough != "2026-09-10" || cp.Folded != 0 {
		t.Fatalf("checkpoint=%+v err=%v", cp, err)
	}
	if _, err = store.Advance(ctx, s, "2026-09-10", store.Day{Date: "2026-09-12"}, "2026-09-20"); !errors.Is(err, store.ErrOutOfOrder) {
		t.Fatalf("overlap=%v", err)
	}
	if _, err = store.Advance(ctx, s, "2026-09-13", store.Day{Date: "2026-09-12", CI: store.Agg{Jobs: 1}}, "2026-09-20"); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("nonempty skip=%v", err)
	}
	if _, err = store.Advance(ctx, s, "2026-09-13", store.Day{Date: "2026-09-12"}, "2026-09-20"); err != nil {
		t.Fatal(err)
	}
	cp, _, err = s.Checkpoint(ctx)
	if err != nil || cp.Unverified != 12 || cp.CI.Jobs != 2 {
		t.Fatalf("skip=%+v err=%v", cp, err)
	}
	if _, err = store.Fold(ctx, s, store.Day{Date: "2026-09-13"}); err != nil {
		t.Fatal(err)
	}
}
