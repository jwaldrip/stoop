package passes

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func TestEnvironmentWitnessFirestore(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	const repo = "42"
	environment := "je-" + idleHash(1)
	other := "je-" + idleHash(2)
	origin, _, _ := environmentSecurityFixture()
	makeEnv := func(key string, n int, env string) Envelope {
		return Envelope{Key: key, Signature: "s-" + idleHash(n), Pathset: Pathset{ID: "ps-" + idleHash(n+1000), BlobHash: idleHash(n + 1000)}, Content: "c-" + idleHash(n+2000), ProofHash: idleHash(n + 3000), Environment: env, sealed: true, idle: Retention, protected: now.Add(Retention)}
	}
	for i, tc := range []struct {
		name   string
		change func(*Origin)
		want   bool
	}{
		{"pull request", func(o *Origin) { *o = replayOrigin() }, true},
		{"push", func(o *Origin) {
			o.Event = "push"
			o.Ref = "refs/heads/main"
			o.ConfigRef = "private-owner/private-repo/.github/workflows/private.yml@" + o.Ref
		}, true},
		{"merge group", func(o *Origin) {
			o.Event = "merge_group"
			o.Ref = "refs/heads/queue"
			o.ConfigRef = "private-owner/private-repo/.github/workflows/private.yml@" + o.Ref
		}, true},
		{"dependabot", func(o *Origin) { o.Actor = "dependabot[bot]" }, true},
		{"dispatch", func(o *Origin) { o.Event = "workflow_dispatch" }, true},
		{"schedule", func(o *Origin) { o.Event = "schedule" }, true},
		{"gitlab", func(o *Origin) { o.Provider = ciauth.GitLab }, false},
	} {
		o := origin
		tc.change(&o)
		key := fmt.Sprintf("origin-%d", i)
		env := makeEnv(key, i+1, environment)
		if err := store.Publish(ctx, repo, env, o, now); err != nil {
			t.Fatal(err)
		}
		page, err := store.CandidatesEnvironment(ctx, repo, key, "", environment, now)
		if err != nil || (len(page.Candidates) == 1) != tc.want {
			t.Fatalf("%s: %+v %v", tc.name, page, err)
		}
	}

	// An old pass gets a new environment on duplicate publication and replay.
	env := makeEnv("duplicate", 70, "")
	if err := store.Publish(ctx, repo, env, origin, now); err != nil {
		t.Fatal(err)
	}
	env.Environment = environment
	if err := store.Publish(ctx, repo, env, origin, now); err != nil {
		t.Fatal(err)
	}
	u := Usage{Key: env.Key, Signature: env.Signature, ProofHash: env.ProofHash, Environment: other, witness: &origin, now: func() time.Time { return now }, idle: Retention}
	if err := store.Use(ctx, repo, u, func(map[string]struct{}, time.Time) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{environment, other} {
		page, err := store.CandidatesEnvironment(ctx, repo, env.Key, "", id, now)
		if err != nil || len(page.Candidates) != 1 || page.Candidates[0].Witness == nil {
			t.Fatalf("witness %s: %+v %v", id, page, err)
		}
	}
	if err := store.Contradict(ctx, repo, env.Key, env.Signature, origin, now); err != nil {
		t.Fatal(err)
	}
	page, err := store.CandidatesEnvironment(ctx, repo, env.Key, "", environment, now)
	if err != nil || len(page.Candidates) != 1 || page.Candidates[0].ContestedBy == nil {
		t.Fatalf("contested row: %+v %v", page, err)
	}

	// The read limit applies to scanned rows, not matching results.
	for n := 1; n <= 65; n++ {
		id := other
		if n == 65 {
			id = environment
		}
		if err := store.Publish(ctx, repo, makeEnv("pages", n, id), origin, now); err != nil {
			t.Fatal(err)
		}
	}
	page, err = store.CandidatesEnvironment(ctx, repo, "pages", "", environment, now)
	if err != nil || len(page.Candidates) != 0 || page.NextCursor == nil {
		t.Fatalf("first page: %+v %v", page, err)
	}
	page, err = store.CandidatesEnvironment(ctx, repo, "pages", *page.NextCursor, environment, now)
	if err != nil || len(page.Candidates) != 1 || page.NextCursor != nil {
		t.Fatalf("second page: %+v %v", page, err)
	}
	for n := 1; n <= 17; n++ {
		if err := store.Publish(ctx, repo, makeEnv("matches", n, environment), origin, now); err != nil {
			t.Fatal(err)
		}
	}
	page, err = store.CandidatesEnvironment(ctx, repo, "matches", "", environment, now)
	if err != nil || len(page.Candidates) != 16 || page.NextCursor == nil {
		t.Fatalf("full page: %+v %v", page, err)
	}
	page, err = store.CandidatesEnvironment(ctx, repo, "matches", *page.NextCursor, environment, now)
	if err != nil || len(page.Candidates) != 1 || page.NextCursor != nil {
		t.Fatalf("remaining match: %+v %v", page, err)
	}
}
