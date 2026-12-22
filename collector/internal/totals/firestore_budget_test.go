package totals

import (
	"bytes"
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

// A badge refresh is one project read and four aggregation reads: the two SUM
// groups Aggregate already reads, over each of two 15-day chunks, in one
// read-only transaction. The reads are counted on the wire against a fake
// server, so this runs without the emulator. Before Sums a refresh made one
// project read and twenty aggregation and document reads, which does not fit
// the 2.5 s the flight is given.
func TestBadgeRefreshReadBudget(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	jobs, projects, _ := badgeFixture(now)
	db, fake := startFakeFirestore(t, rowsOf(jobs), projects...)
	if _, err := New(db, func() time.Time { return now }, nil).Badge(ctx, "boundary", true, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	refresh := fake.take()
	if refresh.lookups != 1 || len(refresh.aggs) != 4 || refresh.queries != 0 {
		t.Fatalf("a refresh made %d project reads, %d aggregation reads and %d document queries; want 1, 4 and 0", refresh.lookups, len(refresh.aggs), refresh.queries)
	}
	if len(refresh.begins) != 1 || refresh.begins[0].GetOptions().GetReadOnly() == nil || refresh.commits != 1 {
		t.Fatalf("a refresh did not read in one read-only transaction: %d begun, %d committed", len(refresh.begins), refresh.commits)
	}
	for i, req := range refresh.aggs {
		if len(req.GetTransaction()) == 0 || !bytes.Equal(req.GetTransaction(), refresh.aggs[0].GetTransaction()) {
			t.Fatalf("aggregation read %d is not in the transaction the others used", i)
		}
	}

	// Compare exact wire queries with Aggregate for the two expected sets
	// of dates. Both scans must include recent days, not just the newer half.
	for offset := range 2 {
		var dates []string
		for i := range 15 {
			dates = append(dates, date(midnight(now).AddDate(0, 0, -29+offset+2*i)))
		}
		if _, err := db.Aggregate(ctx, store.Filter{PKey: "boundary", Source: store.CI, Days: dates}); err != nil {
			t.Fatal(err)
		}
	}
	aggregate := map[string]bool{}
	for _, req := range fake.take().aggs {
		aggregate[describeQuery(req)] = true
	}
	sent := map[string]bool{}
	perDay := map[string]int{}
	for _, req := range refresh.aggs {
		query := describeQuery(req)
		if !aggregate[query] {
			t.Fatalf("Aggregate never sends this query:\n%s", query)
		}
		if sent[query] {
			t.Fatalf("the badge sent a query twice:\n%s", query)
		}
		sent[query] = true
		chunk := requestDays(req)
		if len(chunk) == 0 || len(chunk) > 15 {
			t.Fatalf("a chunk of %d days: %s", len(chunk), query)
		}
		for _, day := range chunk {
			perDay[day]++
		}
	}
	if len(perDay) != 30 {
		t.Fatalf("the badge read %d days, want 30", len(perDay))
	}
	for day, n := range perDay {
		if n != 2 {
			t.Fatalf("%s is read %d times, want once for each of the two SUM groups", day, n)
		}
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
