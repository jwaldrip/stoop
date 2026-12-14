package totals

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

func TestFoldWaitsForFinalizationGrace(t *testing.T) {
	ctx := context.Background()
	db := memory.New()
	day := time.Date(2026, 11, 29, 23, 59, 59, 0, time.UTC)
	job := store.Job{ID: "late", PKey: "project", Source: store.CI, Day: "2026-11-29", Established: true, Seq: 1, AcceptedAt: day, ExpireAt: day.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}
	if err := db.Update(ctx, func(tx store.Tx) error { return tx.PutJob(job) }); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.CI, "2026-11-29"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 0, 0, 30, 0, time.UTC)
	payload, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var before Response
	if err := json.Unmarshal(payload, &before); err != nil {
		t.Fatal(err)
	}
	if before.Last30.Jobs != 1 {
		t.Fatal("grace omitted live job")
	}
	cp, ok, err := db.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok && cp.Through >= "2026-11-29" {
		t.Fatal("folded before grace elapsed")
	}
	now = time.Date(2026, 12, 2, 0, 1, 0, 0, time.UTC)
	payload, err = New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var after Response
	if err := json.Unmarshal(payload, &after); err != nil {
		t.Fatal(err)
	}
	if after.Last30.Jobs != 1 {
		t.Fatal("fold lost job")
	}
	cp, ok, err = db.Checkpoint(ctx)
	if err != nil || !ok || cp.Through != "2026-11-29" || cp.Folded != 1 {
		t.Fatalf("checkpoint=%+v present=%v err=%v", cp, ok, err)
	}
}
