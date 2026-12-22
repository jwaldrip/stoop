package hosted

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

func indexRepository(t *testing.T, s *firestoreStore, repo Repository) repositoryDoc {
	t.Helper()
	snap, err := s.repoRef(repo.ID).Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var d repositoryDoc
	if err := snap.DataTo(&d); err != nil {
		t.Fatal(err)
	}
	d.UpdateTime = snap.UpdateTime
	return d
}

func TestHostedFirestoreAttemptIndex(t *testing.T) {
	ctx := t.Context()
	s := NewStore(hostedDatabase(t)).(*firestoreStore)
	repo := Repository{ID: "10", OwnerID: "20", InstallationID: "30", Mode: "private", Visibility: "private"}
	const name = "example/project"
	publish := func(r RunRecord) {
		t.Helper()
		if err := s.Publish(ctx, name, repo, r); err != nil {
			t.Fatal(err)
		}
	}
	attempts := func(want ...RunRecord) (string, []RunRecord) {
		t.Helper()
		generation, got, err := s.Attempts(ctx, repo)
		if err != nil || generation == "" || len(got) != len(want) {
			t.Fatalf("got generation %q, %d attempts, %v; want %d", generation, len(got), err, len(want))
		}
		for i, r := range want {
			r.Commands = nil
			if !reflect.DeepEqual(got[i], r) {
				t.Fatalf("summary %d: got %+v, want %+v", i, got[i], r)
			}
		}
		return generation, got
	}
	legacy, err := DecodeRun(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	priced, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	priced.Cost.Rates = "stoop-rates/2"
	priced.Cost.USDMicros = 2
	priced.Breakdown = &Breakdown{
		Jobs:    JobOutcomes{Mixed: 1, NotLaunched: 1},
		Classes: []RateClass{{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 20, USDMicros: 2}},
	}
	priced.BadgeSnapshot = &BadgeSnapshot{AsOf: priced.Run.UpdatedAt, Jobs: 1, NetSavedMS: -100}
	checkBlockTTL := func(d repositoryDoc, want time.Time) {
		t.Helper()
		snap, err := s.indexRuns(d).Doc("0").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var block attemptBlock
		if err := snap.DataTo(&block); err != nil || !block.ExpireAt.Equal(want) {
			t.Fatalf("block TTL: got %v, want earliest deadline %v, %v", block.ExpireAt, want, err)
		}
	}
	publish(priced)
	pricedExpiry := indexRepository(t, s, repo).ExpireAt
	publish(legacy)
	checkBlockTTL(indexRepository(t, s, repo), pricedExpiry)
	gen, before := attempts(legacy, priced)
	page, err := s.Records(ctx, repo, gen, []RunRecord{before[1], before[0]})
	if err != nil || !reflect.DeepEqual(page, []RunRecord{priced, legacy}) {
		t.Fatalf("reversed page with commands: %+v, %v", page, err)
	}
	if _, err := s.Records(ctx, repo, "", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing generation accepted on empty page: %v", err)
	}

	// A replacement must remove the previous totals, even when its sort key moves.
	replacement := legacy
	replacement.Run.StartedAt--
	replacement.Totals.CommandMS++
	publish(replacement)
	replacementExpiry := indexRepository(t, s, repo).ExpireAt
	if _, err := s.Records(ctx, repo, gen, before[:1]); !errors.Is(err, ErrHistoryChanged) {
		t.Fatalf("hydrated replacement under the old summary: %v", err)
	}
	attempts(replacement, priced)
	if _, err := s.Records(ctx, repo, gen, before[1:]); err != nil {
		t.Fatalf("unchanged attempt lost on replacement: %v", err)
	}

	// A pre-index collector rewrites the repo without the marker. A new
	// publish before the next read must not create an incomplete index.
	ref := s.repoRef(repo.ID)
	if _, err := ref.Update(ctx, []firestore.Update{{Path: "attempt_index", Value: firestore.Delete}}); err != nil {
		t.Fatal(err)
	}
	prior := indexRepository(t, s, repo)
	third := legacy
	third.Run.ID++
	publish(third)
	// Force an intermediate batch to commit before the stale builder loses
	// its final precondition. None of those staged blocks may become visible.
	stale := make([]indexedAttempt, 8*blockRows+1)
	for i := range stale {
		stale[i] = indexedAttempt{Record: before[1], Expires: prior.ExpireAt.UnixMicro()}
		stale[i].Record.Run.ID = int64(i + 1)
	}
	if err := s.installIndex(ctx, prior, stale); err == nil {
		t.Fatal("stale rebuild replaced a concurrent publication")
	}
	// This field cannot decode as []Command. Neither a cold projection nor
	// page hydration of other rows may read it.
	thirdRef := s.runs(repo.ID, gen).Doc(runID(third.Run.ID, third.Run.Attempt))
	if _, err := thirdRef.Update(ctx, []firestore.Update{{Path: "record.commands", Value: "not an array"}}); err != nil {
		t.Fatal(err)
	}
	_, rebuilt := attempts(replacement, priced, third)
	d := indexRepository(t, s, repo)
	if !d.Index.current() {
		t.Fatal("legacy read did not install a complete index")
	}
	checkBlockTTL(d, pricedExpiry)
	page, err = s.Records(ctx, repo, gen, rebuilt[:2])
	if err != nil || !reflect.DeepEqual(page, []RunRecord{replacement, priced}) {
		t.Fatalf("selected page: %+v, %v", page, err)
	}
	if _, err := s.indexRuns(d).Doc("0").Delete(ctx); err != nil {
		t.Fatal(err)
	}
	attempts(replacement, priced, third)
	if got := indexRepository(t, s, repo); !got.Index.current() || got.Index.ID == d.Index.ID {
		t.Fatal("missing index shard was not rebuilt")
	}
	if _, err := ref.Update(ctx, []firestore.Update{{Path: "attempt_index.version", Value: 0}}); err != nil {
		t.Fatal(err)
	}
	attempts(replacement, priced, third)
	if !indexRepository(t, s, repo).Index.current() {
		t.Fatal("stale projection version was not rebuilt")
	}
	// Once warm, even a malformed off-page summary field cannot force a
	// re-read of the run documents. A normal replacement restores this row.
	if _, err := thirdRef.Update(ctx, []firestore.Update{{Path: "record.truncated", Value: "not a bool"}}); err != nil {
		t.Fatal(err)
	}
	attempts(replacement, priced, third)
	publish(third)

	// Age the detail and its projection together. The shard is now due
	// for TTL deletion, but reads must hide the expired member immediately.
	d = indexRepository(t, s, repo)
	expired := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	if _, err := thirdRef.Update(ctx, []firestore.Update{{Path: "expire_at", Value: expired}}); err != nil {
		t.Fatal(err)
	}
	entries := []indexedAttempt{
		{Record: rebuilt[0], Expires: replacementExpiry.UnixMicro()},
		{Record: rebuilt[1], Expires: pricedExpiry.UnixMicro()},
		{Record: rebuilt[2], Expires: expired.UnixMicro()},
	}
	if err := s.installIndex(ctx, d, entries); err != nil {
		t.Fatal(err)
	}
	d = indexRepository(t, s, repo)
	checkBlockTTL(d, expired)
	attempts(replacement, priced)
	// Simulate TTL removing the whole shard before the expired run document.
	if _, err := s.indexRuns(d).Doc("0").Delete(ctx); err != nil {
		t.Fatal(err)
	}
	_, survivors := attempts(replacement, priced)
	checkBlockTTL(indexRepository(t, s, repo), pricedExpiry)
	if page, err := s.Records(ctx, repo, gen, survivors); err != nil || !reflect.DeepEqual(page, []RunRecord{replacement, priced}) {
		t.Fatalf("live attempts after shard expiry: %+v, %v", page, err)
	}
	if _, err := s.Records(ctx, repo, gen, rebuilt[2:]); !errors.Is(err, ErrHistoryChanged) {
		t.Fatalf("expired selected row: %v", err)
	}
	if _, err := thirdRef.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Records(ctx, repo, gen, rebuilt[2:]); !errors.Is(err, ErrHistoryChanged) {
		t.Fatalf("missing selected row: %v", err)
	}

	if err := s.Withdraw(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Attempts(ctx, repo); !errors.Is(err, ErrNotFound) {
		t.Fatalf("withdrawn summaries: %v", err)
	}
	publish(priced)
	newGen, _ := attempts(priced)
	if newGen == gen {
		t.Fatal("republishing after withdrawal reused generation")
	}
	if _, err := s.Records(ctx, repo, gen, before[1:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old generation hydrated an identical replacement: %v", err)
	}
	other := repo
	other.ID = "11"
	if err := s.Publish(ctx, name, other, priced); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Attempts(ctx, repo); !errors.Is(err, ErrNotFound) {
		t.Fatalf("summaries survived name reassignment: %v", err)
	}
	if _, err := s.Records(ctx, repo, newGen, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty page skipped name check: %v", err)
	}
}

func TestHostedFirestoreAttemptRanges(t *testing.T) {
	ctx := t.Context()
	db := hostedDatabase(t)
	s := NewStore(db).(*firestoreStore)
	repo := Repository{ID: "11", OwnerID: "22", InstallationID: "33", Mode: "private", Visibility: "private"}
	const name = "example/ranges"
	r, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	r.Savings = Savings{}
	r.Cost = &Cost{Rates: "stoop-rates/2"}
	r.Comparison = &Comparison{}
	r.Breakdown = &Breakdown{Jobs: JobOutcomes{Other: 1}}
	r.Run.ID = 1
	if err := s.Publish(ctx, name, repo, r); err != nil {
		t.Fatal(err)
	}
	d := indexRepository(t, s, repo)
	runs := s.runs(repo.ID, d.Generation)
	// Seed a full legacy range without hundreds of transactions. The next
	// publish must split that range without dropping the old attempts.
	batch := db.Batch()
	batch.Update(s.repoRef(repo.ID), []firestore.Update{{Path: "attempt_index", Value: firestore.Delete}})
	for id := int64(2); id <= blockRows; id++ {
		r.Run.ID = id
		key := fmt.Sprintf("%016d-%05d-%016d", r.Run.StartedAt, r.Run.Attempt, id)
		batch.Set(runs.Doc(runID(id, r.Run.Attempt)), runDoc{r, key, d.ExpireAt})
		if id%256 == 0 || id == blockRows {
			if _, err := batch.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			batch = db.Batch()
		}
	}
	if _, rows, err := s.Attempts(ctx, repo); err != nil || len(rows) != blockRows {
		t.Fatalf("cold range: %d, %v", len(rows), err)
	}
	for _, id := range []int64{blockRows + 1, blockRows/2 + 1, 1} {
		r.Run.ID = id
		r.Totals.CommandMS = id
		if err := s.Publish(ctx, name, repo, r); err != nil {
			t.Fatal(err)
		}
	}
	gen, rows, err := s.Attempts(ctx, repo)
	if err != nil || len(rows) != blockRows+1 {
		t.Fatalf("split range: %d, %v", len(rows), err)
	}
	for i, row := range rows {
		if row.Run.ID != int64(i+1) || row.Commands != nil || row.Comparison == nil || *row.Comparison != (Comparison{}) || row.Breakdown == nil {
			t.Fatalf("lost identity, comparison or coverage at %d: %+v", i, row)
		}
	}
	page, err := s.Records(ctx, repo, gen, []RunRecord{rows[blockRows], rows[blockRows/2], rows[0]})
	if err != nil || len(page) != 3 {
		t.Fatalf("cross-range hydration: %+v, %v", page, err)
	}
	for _, row := range page {
		if row.Totals.CommandMS != row.Run.ID || len(row.Commands) == 0 {
			t.Fatalf("lost boundary replacement: %+v", row)
		}
	}
}
