package memory_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/store/storetest"
)

func TestFoldRefusesMissingCheckpointAndOverflow(t *testing.T) {
	ctx := context.Background()
	db := memory.New()
	day := store.Day{Date: "2026-12-02"}
	if _, err := store.Fold(ctx, db, day); !errors.Is(err, store.ErrOutOfOrder) {
		t.Fatalf("missing=%v", err)
	}
	cp, err := store.Init(ctx, db, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	cp.Folded = math.MaxInt64
	if err := db.Update(ctx, func(tx store.Tx) error { return tx.PutCheckpoint(cp) }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Fold(ctx, db, day); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("overflow=%v", err)
	}
	got, ok, err := db.Checkpoint(ctx)
	if err != nil || !ok || got != cp {
		t.Fatal("overflow changed checkpoint")
	}
	if _, err := store.Init(ctx, db, "2026-12-01"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("backward skip=%v", err)
	}
}

func TestRecoveryContract(t *testing.T) { storetest.Recovery(t, memory.New()) }

func TestCheckpointLaunchAndSafeIntegerBounds(t *testing.T) {
	cp := store.Checkpoint{Through: "2026-01-02", UnverifiedThrough: "2026-01-02", Unverified: 2}
	if !store.ValidCheckpoint(cp, "2026-01-01") {
		t.Fatal("valid launch span rejected")
	}
	cp.Unverified = 3
	if store.ValidCheckpoint(cp, "2026-01-01") {
		t.Fatal("count exceeds launch span")
	}
	cp.Unverified = 9_007_199_254_740_992
	if store.ValidCheckpointFields(cp) || store.ValidCheckpoint(cp, "2026-01-01") {
		t.Fatal("unsafe integer accepted")
	}
	cp.Unverified = 1
	if store.ValidCheckpoint(cp, "2026-01-03") || store.ValidCheckpoint(cp, "") {
		t.Fatal("unverified data before launch accepted")
	}
}
