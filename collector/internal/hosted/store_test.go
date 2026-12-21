package hosted

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

func hostedDatabase(t *testing.T) *firestore.Client {
	t.Helper()
	addr := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if addr == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("Firestore emulator required")
		}
		t.Skip("Firestore emulator not configured")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	ctx := context.Background()
	db, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-hosted-test-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestHostedFirestoreLifecycle(t *testing.T) {
	ctx := context.Background()
	db := hostedDatabase(t)
	s := NewStore(db)
	nonce := strings.Repeat("a", 43)
	expiry := time.Now().Add(5 * time.Minute)
	if err := s.RememberLogin(ctx, nonce, expiry); err != nil {
		t.Fatal(err)
	}
	if err := s.RememberLogin(ctx, nonce, expiry); err == nil {
		t.Fatal("duplicate nonce accepted")
	}
	loginRef := s.(*firestoreStore).loginRef(nonce)
	if loginRef.ID == nonce {
		t.Fatal("raw nonce used as document ID")
	}
	loginDoc, err := loginRef.Get(ctx)
	if err != nil || len(loginDoc.Data()) != 1 || loginDoc.Data()["expire_at"] == nil {
		t.Fatal("unexpected login state fields")
	}
	restarted := NewStore(db)
	var consumed atomic.Int64
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			ok, err := restarted.ConsumeLogin(ctx, nonce)
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				consumed.Add(1)
			}
		}()
	}
	group.Wait()
	if consumed.Load() != 1 {
		t.Fatalf("concurrent consumption count: %d", consumed.Load())
	}
	expired := strings.Repeat("b", 43)
	if _, err := s.(*firestoreStore).loginRef(expired).Create(ctx, map[string]any{"expire_at": time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := restarted.ConsumeLogin(ctx, expired); err != nil || ok {
		t.Fatalf("expired nonce consumed: %t %v", ok, err)
	}
	repo := Repository{ID: "10", OwnerID: "20", InstallationID: "30", Mode: "private", Visibility: "private"}
	record, err := DecodeRun(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	publish := func(r Repository, v RunRecord) {
		t.Helper()
		if err := s.Publish(ctx, "example/project", r, v); err != nil {
			t.Fatal(err)
		}
	}
	getMissing := func(r Repository, id, attempt int64) {
		t.Helper()
		if _, err := s.Get(ctx, r, id, attempt); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected missing: %v", err)
		}
	}
	publish(repo, record)
	republished, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	republished.Run = record.Run
	republished.Totals.CommandMS = 12000
	badge := BadgeSnapshot{AsOf: time.Now().Unix(), Jobs: 3, NetSavedMS: -500}
	republished.BadgeSnapshot = &badge
	publish(repo, republished)
	got, err := s.Get(ctx, repo, record.Run.ID, 1)
	if err != nil || got.Totals.CommandMS != 12000 || got.BadgeSnapshot == nil || *got.BadgeSnapshot != badge {
		t.Fatalf("republish: %+v %v", got, err)
	}
	for _, v := range []struct{ id, attempt, started int64 }{{124, 1, 1700000400}, {124, 2, 1700000400}, {125, 1, 1699999000}} {
		r := record
		r.Run.ID = v.id
		r.Run.Attempt = v.attempt
		r.Run.StartedAt = v.started
		r.Run.UpdatedAt = v.started + 1
		publish(repo, r)
	}
	var seen []string
	cursor := ""
	for {
		rows, next, err := s.List(ctx, repo, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.Run.ID == record.Run.ID {
				if r.BadgeSnapshot == nil || *r.BadgeSnapshot != badge {
					t.Fatalf("lost stored badge snapshot: %+v", r.BadgeSnapshot)
				}
			} else if r.BadgeSnapshot != nil {
				t.Fatal("legacy record acquired a badge snapshot")
			}
			seen = append(seen, fmt.Sprintf("%d/%d", r.Run.ID, r.Run.Attempt))
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if fmt.Sprint(seen) != "[124/2 124/1 123/1 125/1]" {
		t.Fatalf("chronological pages: %v", seen)
	}
	if _, _, err := s.List(ctx, repo, "invalid!", 1); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("malformed cursor: %v", err)
	}
	rows, cursor, err := s.List(ctx, repo, "", 1)
	if err != nil || len(rows) != 1 || cursor == "" {
		t.Fatalf("first page: %v %q %v", rows, cursor, err)
	}
	// TTL is asynchronous, so a stale run must be hidden before Firestore removes it.
	var d repositoryDoc
	snap, err := db.Collection("repos").Doc(repo.ID).Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = snap.DataTo(&d); err != nil {
		t.Fatal(err)
	}
	ref := db.Collection("repos").Doc(repo.ID).Collection("generations").Doc(d.Generation).Collection("runs").Doc("125_1")
	if _, err = ref.Update(ctx, []firestore.Update{{Path: "expire_at", Value: time.Now().Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	getMissing(repo, 125, 1)
	rows, _, err = s.List(ctx, repo, "", 100)
	if err != nil || len(rows) != 3 {
		t.Fatalf("expired item appeared in list: %v %v", rows, err)
	}
	changed := repo
	changed.OwnerID = "21"
	publish(changed, record)
	getMissing(repo, 123, 1)
	getMissing(changed, 124, 1)
	if _, _, err = s.List(ctx, changed, cursor, 1); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("stale cursor: %v", err)
	}
	reinstalled := changed
	reinstalled.InstallationID = "31"
	publish(reinstalled, record)
	getMissing(changed, 123, 1)
	internal := reinstalled
	internal.Visibility = "internal"
	publish(internal, record)
	getMissing(reinstalled, 123, 1)
	public := internal
	public.Mode = "public"
	public.Visibility = "public"
	record.Mode = "public"
	publish(public, record)
	getMissing(changed, 123, 1)
	getMissing(public, 124, 1)
	if err = s.Withdraw(ctx, public); err != nil {
		t.Fatal(err)
	}
	getMissing(public, 123, 1)
	if _, err = s.Lookup(ctx, "example/project"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("withdraw lookup: %v", err)
	}
	publish(public, record)
	getMissing(public, 124, 1)
	second := record
	second.Run.ID = 124
	publish(public, second)
	// A different repository reusing the name invalidates the old mapping.
	other := public
	other.ID = "11"
	publish(other, record)
	getMissing(public, 123, 1)
	publish(public, record)
	getMissing(public, 124, 1)
}
