package hosted

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

func jobProjectDoc(t *testing.T, s *firestoreStore, tenant string) projectDoc {
	t.Helper()
	snap, err := s.repoRef(projectID(tenant)).Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var d projectDoc
	if err := snap.DataTo(&d); err != nil {
		t.Fatal(err)
	}
	d.UpdateTime, d.ReadTime = snap.UpdateTime, snap.ReadTime
	return d
}

func TestJobReportV2Publication(t *testing.T) {
	ctx := t.Context()
	f, _ := newBitbucketFixture(t)
	s := f.h.providers.store.(*firestoreStore)
	body := sampleJobV2(t)
	for _, token := range []string{"gitlab", "bitbucket"} {
		if w := f.publish(token, body); w.Code != 400 {
			t.Fatalf("%s accepted a CI snapshot: %d", token, w.Code)
		}
	}
	r, err := DecodeJob([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	r.StartedAt = 1
	f.published("circle", jobJSON(t, r), circleReport)
	project, err := s.Project(ctx, circleTenant)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.Rows(ctx, project)
	if err != nil || len(rows) != 1 {
		t.Fatalf("initial projection: %+v, %v", rows, err)
	}
	first := rows[0]
	if first.Run != "pipeline" || first.Job != "build" || first.Shard != 1 || first.ID == "" || !first.Listed || first.Commands != nil ||
		first.StartedAt != first.UpdatedAt-7*24*60*60 || first.RefKind != r.RefKind || first.PR == nil || *first.PR != *r.PR ||
		!first.Reported || first.SHA != r.SHA || !reflect.DeepEqual(first.Comparison, r.Comparison) || !reflect.DeepEqual(first.Facts, r.Facts) {
		t.Fatalf("lost evidence or signed identity: %+v", first)
	}
	r.Seq++
	r.StartedAt = maxSafeInteger
	r.Totals.Commands++
	r.Totals.Skipped++
	r.Comparison.Unmatched++
	r.Commands = append(r.Commands, r.Commands[3])
	f.published("circle", jobJSON(t, r), circleReport)
	f.published("circle", jobJSON(t, r), circleReport)
	f.published("circle", body, circleReport)
	rows, err = s.Rows(ctx, project)
	if err != nil || len(rows) != 1 || rows[0].ID != first.ID || rows[0].Seq != r.Seq || rows[0].StartedAt != rows[0].UpdatedAt ||
		rows[0].Totals != r.Totals || !reflect.DeepEqual(rows[0].Comparison, r.Comparison) || rows[0].Commands != nil {
		t.Fatalf("late retries or replacement changed totals: %+v, %v", rows, err)
	}
	commands, err := s.Detail(ctx, project, []string{strings.Repeat("f", 64), first.ID})
	if err != nil || len(commands) != 1 || !reflect.DeepEqual(commands[first.ID], r.Commands) {
		t.Fatalf("latest ledger or missing detail: %+v, %v", commands, err)
	}
	f.published("circle", jobBody("private", 1, 1, 0), circleReport)
	rows, more, err := s.Jobs(ctx, project, 2)
	if err != nil || more || len(rows) != 2 || rows[0].Commands != nil || rows[1].Commands != nil || rows[0].Shard == rows[1].Shard {
		t.Fatalf("legacy projection of mixed shards: %+v, %t, %v", rows, more, err)
	}
	// A Buildkite token's signed commit outranks a different body SHA.
	r.Source = "github.com/acme/app"
	f.published("kite", jobJSON(t, r), kiteReport)
	kite := jobProjectDoc(t, s, kiteTenant)
	rows, err = s.Rows(ctx, kite.Project)
	if err != nil || len(rows) != 1 || rows[0].SHA != f.jobs["kite"].SHA || rows[0].Reported || rows[0].Facts == nil {
		t.Fatalf("Buildkite identity or snapshot: %+v, %v", rows, err)
	}
	// Bitbucket's signed run and REST pipeline identifiers are different.
	bb := f.jobs["bitbucket"]
	bb.PipelineID = "resource-uuid"
	f.jobs["bitbucket"] = bb
	r.Source, r.Facts = "", nil
	f.published("bitbucket", jobJSON(t, r), bbReport)
	rows, err = s.Rows(ctx, jobProjectDoc(t, s, bbTenant).Project)
	if err != nil || len(rows) != 1 || rows[0].Run != bb.RunID || rows[0].PipelineID != bb.PipelineID {
		t.Fatalf("lost Bitbucket pipeline identity: %+v, %v", rows, err)
	}

	stale := jobProjectDoc(t, s, circleTenant)
	f.public[project.Source] = true
	r.Mode, r.Commands = "public", nil
	f.published("circle", jobJSON(t, r), circleReport)
	current := jobProjectDoc(t, s, circleTenant)
	if current.Generation == project.Generation || current.Index != nil {
		t.Fatal("new visibility carried forward an old generation or index")
	}
	if err := s.installJobIndex(ctx, stale, []indexedJob{{Record: first, Expires: stale.ExpireAt.UnixMicro()}}, nil); err == nil {
		t.Fatal("a stale index builder replaced a new generation")
	}
	if _, err := s.Rows(ctx, project); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read stale generation: %v", err)
	}
	for _, ids := range [][]string{nil, {first.ID}} {
		if _, err := s.Detail(ctx, project, ids); !errors.Is(err, ErrNotFound) {
			t.Fatalf("read stale detail: %v", err)
		}
	}
	rows, err = s.Rows(ctx, current.Project)
	if err != nil || len(rows) != 1 || rows[0].ID != first.ID || rows[0].Listed || rows[0].Facts != nil {
		t.Fatalf("private data in new generation: %+v, %v", rows, err)
	}
	if detail, err := s.Detail(ctx, current.Project, []string{first.ID}); err != nil || len(detail) != 0 {
		t.Fatalf("old detail survived opt-out: %+v, %v", detail, err)
	}
	if err := s.WithdrawProject(ctx, current.Project); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Detail(ctx, current.Project, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("withdrawn generation returned detail: %v", err)
	}
}

func TestHostedFirestoreJobIndex(t *testing.T) {
	ctx := t.Context()
	s := NewProjectStore(hostedDatabase(t)).(*firestoreStore)
	p := Project{Tenant: circleTenant, Source: "github.com/acme/app", Mode: "private", Visibility: "private"}
	old := time.Now().Add(-24 * time.Hour).Unix()
	r := JobRecord{
		Run: "older", Job: "job", Seq: 1, UpdatedAt: old, Rate: new(int64), Comparison: &Comparison{Matched: 1},
		Totals: JobTotals{Commands: 1, Ran: 1}, Facts: &runFacts{Conclusion: "running", Jobs: &jobFacts{RunnerMS: new(int64)}},
		Commands: []Command{{Cmd: strings.Repeat("a", 32), Decision: "run"}},
	}
	if err := s.PublishJob(ctx, p, r); err != nil {
		t.Fatal(err)
	}
	p = jobProjectDoc(t, s, p.Tenant).Project
	rows, _, err := s.Jobs(ctx, p, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("first job: %+v, %v", rows, err)
	}
	first := rows[0]
	ref := s.runs(projectID(p.Tenant), p.Generation).Doc(first.ID)
	set := func(ref *firestore.DocumentRef, path string, value any) {
		t.Helper()
		if _, err := ref.Update(ctx, []firestore.Update{{Path: path, Value: value}}); err != nil {
			t.Fatal(err)
		}
	}
	// Neither the cold projection nor the old list API may fetch commands.
	set(ref, "record.commands", "not an array")
	if got, _, err := s.Jobs(ctx, p, 1); err != nil || !reflect.DeepEqual(got, rows) {
		t.Fatalf("legacy Jobs fetched command detail: %+v, %v", got, err)
	}
	if got, err := s.Rows(ctx, p); err != nil || !reflect.DeepEqual(got, rows) {
		t.Fatalf("cold projection fetched command detail: %+v, %v", got, err)
	}
	d := jobProjectDoc(t, s, p.Tenant)
	if !d.Index.current() || d.Index.Blocks != 1 {
		t.Fatalf("index not installed: %+v", d.Index)
	}
	block := s.indexBlocks(projectID(p.Tenant), p.Generation, d.Index.ID).Doc("0")
	snap, err := block.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := decodeBlock[indexedJob](snap)
	if err != nil || len(entries) != 1 || entries[0].Record.Commands != nil || !entries[0].Record.Listed {
		t.Fatalf("unexpected indexed job: %+v, %v", entries, err)
	}
	set(ref, "record.commands", r.Commands)
	// Poison only an old, non-overlap summary. A hot read must get this row
	// exclusively from its block and preserve both explicit zeros.
	set(ref, "record.seq", "not an integer")
	got, err := s.Rows(ctx, p)
	if err != nil || !reflect.DeepEqual(got, rows) || got[0].Rate == nil || got[0].Facts.Jobs.RunnerMS == nil {
		t.Fatalf("warm read lost data or scanned old jobs: %+v, %v", got, err)
	}
	// A daily retention extension rewrites the project but keeps the marker.
	set(s.repoRef(projectID(p.Tenant)), "expire_at", time.Now().Add(retention-48*time.Hour))
	recent := JobRecord{Run: "newer", Job: "job", Seq: 1, UpdatedAt: time.Now().Unix()}
	if err := s.PublishJob(ctx, p, recent); err != nil {
		t.Fatal(err)
	}
	if next := jobProjectDoc(t, s, p.Tenant); !next.Index.current() || next.Index.ID != d.Index.ID {
		t.Fatal("daily extension discarded the index")
	}
	got, err = s.Rows(ctx, p)
	if err != nil || len(got) != 2 || got[0].Run != recent.Run || !reflect.DeepEqual(got[1], first) {
		t.Fatalf("hot tail order: %+v, %v", got, err)
	}
	set(ref, "record.seq", r.Seq)
	if _, err := block.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if rebuilt, err := s.Rows(ctx, p); err != nil || !reflect.DeepEqual(rebuilt, got) {
		t.Fatalf("missing block lost history: %+v, %v", rebuilt, err)
	}
	next := jobProjectDoc(t, s, p.Tenant)
	if !next.Index.current() || next.Index.ID == d.Index.ID {
		t.Fatal("missing block did not rebuild")
	}
	// Age the original and its indexed copy. Firestore TTL has not yet
	// removed either document; neither summary nor detail may expose it.
	expired := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	set(ref, "expire_at", expired)
	entries = []indexedJob{{Record: first, Expires: expired.UnixMicro()}, {Record: got[0], Expires: next.ExpireAt.UnixMicro()}}
	if err := s.installJobIndex(ctx, next, entries, nil); err != nil {
		t.Fatal(err)
	}
	d = jobProjectDoc(t, s, p.Tenant)
	block = s.indexBlocks(projectID(p.Tenant), p.Generation, d.Index.ID).Doc("0")
	snap, err = block.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var stored attemptBlock
	if err := snap.DataTo(&stored); err != nil || !stored.ExpireAt.Equal(expired) {
		t.Fatalf("index extended the oldest row's lifetime: %v, %v", stored.ExpireAt, err)
	}
	if live, err := s.Rows(ctx, p); err != nil || len(live) != 1 || live[0].Run != recent.Run {
		t.Fatalf("expired member retained: %+v, %v", live, err)
	}
	if detail, err := s.Detail(ctx, p, []string{first.ID}); err != nil || len(detail) != 0 {
		t.Fatalf("expired commands returned: %+v, %v", detail, err)
	}
}

func TestHostedFirestoreJobIndexRefresh(t *testing.T) {
	ctx := t.Context()
	db := hostedDatabase(t)
	s := NewProjectStore(db).(*firestoreStore)
	p := Project{Tenant: circleTenant, Source: "github.com/acme/app", Mode: "private", Visibility: "private"}
	old := time.Now().Add(-time.Hour).Unix()
	if err := s.PublishJob(ctx, p, JobRecord{Run: "initial", Job: "initial", Seq: 1, UpdatedAt: old}); err != nil {
		t.Fatal(err)
	}
	d := jobProjectDoc(t, s, p.Tenant)
	p = d.Project
	runs := s.runs(projectID(p.Tenant), p.Generation)
	// Populate more than one block in batches, without hundreds of publishes.
	seed := func(n int, seq, updated int64) {
		t.Helper()
		batch := db.Batch()
		for i := 1; i <= n; i++ {
			id := fmt.Sprintf("%064x", i)
			r := JobRecord{Run: "matrix", Job: id, UpdatedAt: updated, Seq: seq, Totals: JobTotals{Commands: seq}}
			batch.Set(runs.Doc(id), jobDoc{r, fmt.Sprintf("%016d-%s", updated, id), d.ExpireAt})
			if i%256 == 0 || i == n {
				if _, err := batch.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				batch = db.Batch()
			}
		}
	}
	seed(blockRows, 1, old)
	if rows, err := s.Rows(ctx, p); err != nil || len(rows) != blockRows+1 {
		t.Fatalf("cold matrix: %d, %v", len(rows), err)
	}
	base := jobProjectDoc(t, s, p.Tenant)
	if !base.Index.current() || base.Index.Blocks < 2 {
		t.Fatal("matrix did not split into multiple blocks")
	}
	// A refresh merges its deltas with the index; it must not go back to a
	// full scan even when enough new jobs have arrived to trigger compaction.
	if _, err := runs.Doc(fmt.Sprintf("%064x", blockRows)).Update(ctx, []firestore.Update{{Path: "record.seq", Value: "invalid"}}); err != nil {
		t.Fatal(err)
	}
	seed(jobIndexRefresh, 2, time.Now().Unix())
	rows, err := s.Rows(ctx, p)
	if err != nil || len(rows) != blockRows+1 || rows[jobIndexRefresh-1].Seq != 2 || rows[jobIndexRefresh].Seq != 1 {
		t.Fatalf("refresh didn't retain exactly one latest row per job: %d, %v", len(rows), err)
	}
	fresh := jobProjectDoc(t, s, p.Tenant)
	if !fresh.Index.current() || fresh.Index.ID == base.Index.ID {
		t.Fatal("tail was not compacted")
	}
	if _, err := s.indexBlocks(projectID(p.Tenant), p.Generation, base.Index.ID).Doc("0").Get(ctx); !missing(err) {
		t.Fatalf("previous block not retired: %v", err)
	}
	if same, err := s.Rows(ctx, p); err != nil || !reflect.DeepEqual(same, rows) {
		t.Fatalf("overlap changed the matrix: %v", err)
	}
	if latest := jobProjectDoc(t, s, p.Tenant); !latest.Index.current() || latest.Index.ID != fresh.Index.ID {
		t.Fatal("unchanged overlap caused another index rewrite")
	}
}
