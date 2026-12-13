package totals

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	firestorestore "github.com/jwaldrip/stoop/collector/internal/store/firestore"
)

func TestFirestoreWorstCaseRefreshDeadline(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-cost-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := firestorestore.NewForEmulator(client)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	today := midnight(now)
	first := date(today.AddDate(0, 0, -34))
	if err := db.MarkLaunch(ctx, store.CI, first); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkLaunch(ctx, store.Developer, first); err != nil {
		t.Fatal(err)
	}
	err = db.Update(ctx, func(tx store.Tx) error {
		for i := range 35 {
			day := date(today.AddDate(0, 0, i-34))
			for _, source := range []store.Source{store.CI, store.Developer} {
				j := store.Job{ID: fmt.Sprintf("%s-%d", source, i), PKey: "project", Source: source, Day: day, Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 100, LargestSavedMS: 100}}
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
	request, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	started := time.Now()
	body, err := New(db, func() time.Time { return now }, nil).Totals(request, true, func() bool { return true })
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("refresh after %s: %v", elapsed, err)
	}
	var result Response
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	if result.Last30.Jobs != 30 || result.Since.Jobs != 35 {
		t.Fatalf("result=%+v", result)
	}
	if elapsed >= 2500*time.Millisecond {
		t.Fatalf("refresh took %s", elapsed)
	}
}

func TestFirestoreRecoversRetainedOldJobs(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-recovery-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := firestorestore.NewForEmulator(client)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	today := midnight(now)
	old := date(today.AddDate(0, 0, -800))
	if _, err := store.Init(ctx, db, old); err != nil {
		t.Fatal(err)
	}
	for _, source := range []store.Source{store.CI, store.Developer} {
		if err := db.MarkLaunch(ctx, source, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Update(ctx, func(tx store.Tx) error {
		for _, source := range []store.Source{store.CI, store.Developer} {
			for _, age := range []int{50, 40} {
				j := store.Job{ID: fmt.Sprintf("%s-%d", source, age), PKey: "project", Source: source, Day: date(today.AddDate(0, 0, -age)), Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}
				if err := tx.PutJob(j); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int64{1, 2, 2} {
		req, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		body, err := New(db, func() time.Time { return now }, nil).Totals(req, true, func() bool { return true })
		cancel()
		if err != nil {
			t.Fatalf("refresh=%d err=%v", i, err)
		}
		var out Response
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		if out.Since.Jobs != want || out.Since.Developer.Checks != want || out.Since.Complete {
			t.Fatalf("refresh=%d result=%+v", i, out)
		}
	}
}

func TestFirestoreRecoveryDoesNotCountBeforeLaunch(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-launch-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := firestorestore.NewForEmulator(client)
	launch := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := db.MarkLaunch(ctx, store.CI, date(launch)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset     int
		unverified int64
	}{{0, 0}, {33, 0}, {34, 0}, {35, 1}} {
		now := launch.AddDate(0, 0, tc.offset)
		body, err := New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		var r Response
		if err := json.Unmarshal(body, &r); err != nil {
			t.Fatal(err)
		}
		cp, _, err := db.Checkpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if cp.Unverified != tc.unverified || r.Since.UnverifiedDays != tc.unverified || r.Since.PendingDays != 0 || r.Since.CompleteFrom < r.Since.From {
			t.Fatalf("offset=%d cp=%+v since=%+v", tc.offset, cp, r.Since)
		}
	}
}
