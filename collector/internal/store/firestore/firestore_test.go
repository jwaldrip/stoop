package firestorestore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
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
			Collection     string   `json:"collection"`
			Fields         []string `json:"fields"`
			OptionalFields []string `json:"optional_fields"`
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
		if len(entry.OptionalFields) > 0 {
			putTimed(m, store.Timed{Jobs: 1, Work: store.Work{Jobs: 1}})
			got = got[:0]
			for key := range m {
				got = append(got, key)
			}
			want = append(want, entry.OptionalFields...)
			sort.Strings(got)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s timed fields %v != %v", entry.Collection, got, want)
			}
		}
	}
}

func TestWorkDocumentShapes(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	base := store.Job{
		ID: "job", PKey: "p", Source: store.CI, Day: "2026-12-02", Seq: 1,
		AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35),
		Counters: schema.Counters{Checks: 2, Skipped: 1, SavedMS: 40, LargestSavedMS: 40},
	}
	timed := store.Timed{Jobs: 1, Checks: 2, SavedMS: 40, BaselineMS: 100}
	for _, w := range []store.Work{{}, {Jobs: 1, BaselineMS: 100, WorkMS: 50}} {
		t.Run(fmt.Sprint(w.Jobs), func(t *testing.T) {
			job := base
			timing := timed
			timing.Work = w
			job.Timed = &timing
			got, err := readJob(job.ID, jobMap(job))
			if err != nil || got.Timed == nil || *got.Timed != timing {
				t.Fatalf("round trip=%+v err=%v", got, err)
			}
		})
	}
	job := base
	job.Timed = &timed
	for _, fields := range []map[string]interface{}{
		{"work_jobs": int64(1)},
		{"work_jobs": int64(1), "work_baseline_ms": int64(100)},
		{"work_jobs": int64(1), "work_baseline_ms": int64(100), "work_ms": int64(61)},
	} {
		m := jobMap(job)
		for k, v := range fields {
			m[k] = v
		}
		if _, err := readJob(job.ID, m); err == nil {
			t.Fatalf("accepted invalid fields: %v", fields)
		}
	}
	aggregate := store.Agg{Jobs: 1, JobsSkipping: 1, Counters: base.Counters, Timed: timed}
	aggregate.Timed.Work = store.Work{Jobs: 1, BaselineMS: 100, WorkMS: 50}
	day := store.Day{Date: "2026-12-02", CI: aggregate}
	if got, err := readDay(day.Date, dayMap(day)); err != nil || got != day {
		t.Fatalf("day round trip=%+v err=%v", got, err)
	}
	cp := store.Checkpoint{Through: day.Date, Folded: 1, CI: aggregate}
	if got, err := readCheckpoint(checkpointMap(cp)); err != nil || got != cp {
		t.Fatalf("checkpoint round trip=%+v err=%v", got, err)
	}
	partial := dayMap(day)
	delete(partial, "work_ms")
	if _, err := readDay(day.Date, partial); err == nil {
		t.Fatal("accepted partial day work")
	}
	partialCheckpoint := checkpointMap(cp)
	delete(partialCheckpoint, "timed_checks")
	if _, err := readCheckpoint(partialCheckpoint); err == nil {
		t.Fatal("accepted work without all timing fields")
	}
	m := jobMap(base)
	for k, v := range map[string]interface{}{"work_jobs": int64(1), "work_baseline_ms": int64(100), "work_ms": int64(0)} {
		m[k] = v
	}
	if _, err := readJob(base.ID, m); err == nil {
		t.Fatal("accepted work without timing")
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
	requireIndex(asc("day"), asc("established"), asc("source"), asc("timed_baseline_ms"), asc("timed_checks"), asc("timed_jobs"), asc("timed_overhead_ms"), asc("timed_saved_ms"))
	requireIndex(asc("day"), asc("established"), asc("source"), asc("work_baseline_ms"), asc("work_jobs"), asc("work_ms"))
}

// Firestore answers a SUM only from a composite index on the filter fields and
// exactly the summed fields. Sums and aggregateChunk read firstSums and
// secondSums, so those lists must stay equal to what indexes.json declares for
// a project: a changed group needs a new index, and a deploy without it would
// fail every badge read. TestIndexesCoverQueryShapes pins the declared indexes;
// this pins the fields the queries use to them.
func TestSumGroupsAreIndexed(t *testing.T) {
	b, err := os.ReadFile("indexes.json")
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Indexes []struct {
			Collection string `json:"collectionGroup"`
			Scope      string `json:"queryScope"`
			Fields     []struct {
				Path  string `json:"fieldPath"`
				Order string `json:"order"`
			} `json:"fields"`
		} `json:"indexes"`
	}
	if err := json.Unmarshal(b, &index); err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, entry := range index.Indexes {
		if entry.Collection != "jobs" || entry.Scope != "COLLECTION" {
			continue
		}
		fields := make([]string, len(entry.Fields))
		for i, f := range entry.Fields {
			fields[i] = f.Path + ":" + f.Order
		}
		declared[strings.Join(fields, ",")] = true
	}
	for _, group := range [][]string{firstSums, secondSums} {
		sums := append([]string(nil), group...)
		sort.Strings(sums)
		want := "day:ASCENDING,pkey:ASCENDING,source:ASCENDING"
		for _, name := range sums {
			want += "," + name + ":ASCENDING"
		}
		if !declared[want] {
			t.Errorf("no jobs index for the SUM group %v: want %s", group, want)
		}
	}
}

// A filter that names no project selects every project's jobs. Sums refuses it
// before it uses the client, which this store does not have.
func TestSumsRefusesAFilterWithNoProject(t *testing.T) {
	defer func() {
		if recover() != nil {
			t.Fatal("Sums used the client before it refused the filter")
		}
	}()
	_, err := New(nil).Sums(context.Background(), store.Filter{Source: store.CI, Days: []string{"2026-12-02"}})
	if !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("err=%v", err)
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
	globalLegacy, err := db.Aggregate(ctx, store.Filter{Source: store.CI, Days: days})
	if err != nil || globalLegacy.Timed != (store.Timed{}) {
		t.Fatalf("legacy global timing=%+v err=%v", globalLegacy.Timed, err)
	}
	// The mixed reports fall inside the same window as the legacy-only read.
	storetest.WorkContract(t, db)
	storetest.SumsContract(t, db)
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

func TestEmulatorTimedAggregate(t *testing.T) {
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
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-timed-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := NewForEmulator(client)
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	c := schema.Counters{Checks: 1, Skipped: 1, SavedMS: 10, LargestSavedMS: 10, OverheadMS: 30}
	timing := store.Timed{Jobs: 1, Checks: 1, SavedMS: 10, OverheadMS: 30, BaselineMS: 20}
	err = db.Update(ctx, func(tx store.Tx) error {
		for _, j := range []store.Job{
			{ID: "legacy", PKey: "p", Source: store.CI, Day: "2026-12-02", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: c},
			{ID: "timed", PKey: "p", Source: store.CI, Day: "2026-12-02", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: c, Timed: &timing},
		} {
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	filter := store.Filter{Source: store.CI, Days: []string{"2026-12-02"}}
	got, err := db.Aggregate(ctx, filter)
	if err != nil || got.Jobs != 2 || got.Counters.SavedMS != 20 || got.Timed != timing {
		t.Fatalf("mixed aggregate=%+v err=%v", got, err)
	}
	filter.PKey = "p"
	got, err = db.Aggregate(ctx, filter)
	if err != nil || got.Timed != (store.Timed{}) || got.Jobs != 2 {
		t.Fatalf("project aggregate=%+v err=%v", got, err)
	}
}

func TestTimedStoredShapes(t *testing.T) {
	c := schema.Counters{Checks: 2, Skipped: 1, SavedMS: 10, OverheadMS: 20}
	timed := store.Timed{Jobs: 1, Checks: 2, SavedMS: 10, OverheadMS: 20, BaselineMS: 30}
	j := store.Job{Source: store.CI, Counters: c, Timed: &timed}
	d := store.Day{Date: "2026-12-01", CI: store.Agg{Jobs: 1, Counters: c, Timed: timed}}
	cp := store.Checkpoint{Through: d.Date, CI: d.CI}
	for name, tc := range map[string]struct {
		m    map[string]interface{}
		read func(map[string]interface{}) error
	}{
		"job":        {jobMap(j), func(m map[string]interface{}) error { _, err := readJob("j", m); return err }},
		"day":        {dayMap(d), func(m map[string]interface{}) error { _, err := readDay(d.Date, m); return err }},
		"checkpoint": {checkpointMap(cp), func(m map[string]interface{}) error { _, err := readCheckpoint(m); return err }},
	} {
		t.Run(name, func(t *testing.T) {
			if err := tc.read(tc.m); err != nil {
				t.Fatal(err)
			}
			for _, key := range timedNames {
				v := tc.m[key]
				delete(tc.m, key)
				if err := tc.read(tc.m); err == nil {
					t.Fatalf("accepted partial group without %s", key)
				}
				tc.m[key] = v
			}
			tc.m["timed_baseline_ms"] = int64(-1)
			if err := tc.read(tc.m); err == nil {
				t.Fatal("accepted negative baseline")
			}
		})
	}
}

func TestBadStoredDocumentRejected(t *testing.T) {
	m := jobMap(store.Job{Counters: schema.Counters{Checks: 1}})
	m["unexpected"] = 1
	if _, err := readJob("x", m); err != store.ErrBadDoc {
		t.Fatalf("error=%v", err)
	}
}
