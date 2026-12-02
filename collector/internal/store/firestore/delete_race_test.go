package firestorestore

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

func TestDeleteRejectsReplacedReport(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must use loopback")
	}
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-race-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := NewForEmulator(client)
	now := time.Now().UTC()
	job := store.Job{ID: "shared", PKey: "first", Source: store.CI, Day: "2026-12-01", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}
	ref := client.Collection("jobs").Doc(job.ID)
	if _, err = ref.Set(ctx, jobMap(job)); err != nil {
		t.Fatal(err)
	}
	snapshot, err := ref.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	job.PKey = "second"
	if _, err = ref.Set(ctx, jobMap(job)); err != nil {
		t.Fatal(err)
	}
	if err = db.deleteSnapshots(ctx, []*firestore.DocumentSnapshot{snapshot}); err == nil {
		t.Fatal("deleted replacement")
	}
	current, err := ref.Get(ctx)
	if err != nil || current.Data()["pkey"] != "second" {
		t.Fatalf("replacement lost: %v", err)
	}
}
