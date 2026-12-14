package firestorestore

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"sort"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/storetest"
)

func TestStoredFieldsMatchSchema(t *testing.T) {
	b, err := os.ReadFile("../../../schema/metrics-report-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Stored []struct {
			Collection string   `json:"collection"`
			Fields     []string `json:"fields"`
		} `json:"stored"`
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	maps := map[string]map[string]interface{}{"jobs": jobMap(store.Job{}), "projects": projectMap(store.Project{}), "days": dayMap(store.Day{}), "checkpoints": checkpointMap(store.Checkpoint{}), "days-v2": dayMap(store.Day{}), "checkpoints-v2": checkpointMap(store.Checkpoint{}), "meta": {"first_day": "", "developer_first_day": ""}}
	for _, entry := range spec.Stored {
		m, ok := maps[entry.Collection]
		if !ok {
			t.Fatalf("missing collection %s", entry.Collection)
		}
		got := make([]string, 0, len(m))
		for key := range m {
			got = append(got, key)
		}
		sort.Strings(got)
		want := append([]string(nil), entry.Fields...)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s fields %v != %v", entry.Collection, got, want)
		}
	}
}

func TestIndexesCoverQueryShapes(t *testing.T) {
	b, err := os.ReadFile("indexes.json")
	if err != nil {
		t.Fatal(err)
	}
	type field struct {
		Path  string `json:"fieldPath"`
		Order string `json:"order"`
	}
	var index struct {
		Indexes []struct {
			Collection string  `json:"collectionGroup"`
			Scope      string  `json:"queryScope"`
			Fields     []field `json:"fields"`
		} `json:"indexes"`
	}
	if err := json.Unmarshal(b, &index); err != nil {
		t.Fatal(err)
	}
	requireIndex := func(fields ...field) {
		t.Helper()
		for _, entry := range index.Indexes {
			if entry.Collection == "jobs" && entry.Scope == "COLLECTION" && reflect.DeepEqual(entry.Fields, fields) {
				return
			}
		}
		t.Errorf("missing jobs index: %v", fields)
	}
	asc := func(name string) field { return field{name, "ASCENDING"} }
	for _, base := range []string{"pkey", "established"} {
		requireIndex(asc(base), asc("source"), asc("day"))
		requireIndex(asc(base), asc("source"), asc("day"), asc("skipped"))
		for _, maximum := range []string{"largest_saved_ms", "longest_unchanged_s"} {
			requireIndex(asc(base), asc("source"), asc("day"), field{maximum, "DESCENDING"})
		}
		// Firestore needs one covering index per SUM group in aggregateChunk.
		// The emulator also answers these queries with only the count indexes.
		requireIndex(asc("day"), asc(base), asc("source"), asc("checks"), asc("saved_ms"), asc("skipped"), asc("skipped_unknown"))
		requireIndex(asc("day"), asc(base), asc("source"), asc("inputs_checked"), asc("overhead_ms"))
	}
}

func TestEmulatorContract(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must use a loopback address")
	}
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-test-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	legacyDay := map[string]interface{}{"sentinel": "legacy day"}
	legacyCheckpoint := map[string]interface{}{"sentinel": "legacy checkpoint", "v": int64(1)}
	legacyDayRef := client.Collection("days").Doc("2026-12-01")
	legacyCheckpointRef := client.Collection("checkpoints").Doc("totals")
	if _, err := legacyDayRef.Set(ctx, legacyDay); err != nil {
		t.Fatal(err)
	}
	if _, err := legacyCheckpointRef.Set(ctx, legacyCheckpoint); err != nil {
		t.Fatal(err)
	}
	db := NewForEmulator(client)
	if _, exists, err := db.Checkpoint(ctx); err != nil || exists {
		t.Fatalf("legacy checkpoint must be ignored: exists=%v err=%v", exists, err)
	}
	storetest.Run(t, db)
	for _, legacy := range []struct {
		ref  *firestore.DocumentRef
		want map[string]interface{}
	}{{legacyDayRef, legacyDay}, {legacyCheckpointRef, legacyCheckpoint}} {
		snapshot, err := legacy.ref.Get(ctx)
		if err != nil || !reflect.DeepEqual(snapshot.Data(), legacy.want) {
			t.Fatalf("legacy document changed: err=%v", err)
		}
	}
	checkpoint, err := client.Collection("checkpoints-v2").Doc("totals").Get(ctx)
	if err != nil || checkpoint.Data()["v"] != int64(2) {
		t.Fatalf("v2 checkpoint version: err=%v", err)
	}
	empty, err := NewForEmulator(client).Aggregate(ctx, store.Filter{PKey: "missing", Source: store.CI, Days: []string{"2026-12-02"}})
	if err != nil || empty.Jobs != 0 || empty.Counters.Checks != 0 {
		t.Fatalf("empty aggregate=%+v err=%v", empty, err)
	}
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	err = db.Update(ctx, func(tx store.Tx) error {
		if err := tx.PutJob(store.Job{ID: "proof-job", PKey: "proof", Source: store.CI, Day: "2026-12-02", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: "proof", LastDay: "2026-12-02", ExpireAt: now.AddDate(0, 0, 35)})
	})
	if err != nil {
		t.Fatal(err)
	}
	days := make([]string, 30)
	for i := range days {
		days[i] = now.AddDate(0, 0, i-29).Format("2006-01-02")
	}
	filter := store.Filter{PKey: "proof", Source: store.CI, Days: days}
	aggregate, err := db.Aggregate(ctx, filter)
	if err != nil || aggregate.Jobs != 1 || aggregate.Counters.Checks != 1 {
		t.Fatalf("30-day aggregate=%+v err=%v", aggregate, err)
	}
	count, err := db.Count(ctx, filter)
	if err != nil || count != 1 {
		t.Fatalf("30-day count=%d err=%v", count, err)
	}
	b, err := os.ReadFile("../../../schema/metrics-report-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Stored []struct {
			Collection string   `json:"collection"`
			Fields     []string `json:"fields"`
			Legacy     bool     `json:"legacy"`
		} `json:"stored"`
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"jobs": "proof-job", "projects": "proof", "days-v2": "2026-12-01", "checkpoints-v2": "totals", "meta": "launch"}
	for _, entry := range spec.Stored {
		if entry.Legacy {
			continue
		}
		doc, err := client.Collection(entry.Collection).Doc(ids[entry.Collection]).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]string, 0, len(doc.Data()))
		for key := range doc.Data() {
			got = append(got, key)
		}
		want := append([]string(nil), entry.Fields...)
		sort.Strings(got)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("raw %s fields %v != %v", entry.Collection, got, want)
		}
	}
}

func TestBadStoredDocumentRejected(t *testing.T) {
	m := jobMap(store.Job{Counters: schema.Counters{Checks: 1}})
	m["unexpected"] = 1
	if _, err := readJob("x", m); err != store.ErrBadDoc {
		t.Fatalf("error=%v", err)
	}
}
