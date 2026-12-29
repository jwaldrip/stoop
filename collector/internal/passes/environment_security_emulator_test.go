package passes

import (
	"context"
	"testing"
	"time"
)

func environmentSecurityFixture() (Origin, Envelope, time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	origin := replayOrigin()
	origin.Event = "push"
	origin.Ref = "refs/heads/main"
	origin.ConfigRef = "private-owner/private-repo/.github/workflows/private.yml@" + origin.Ref
	env := Envelope{Key: "security", Signature: "s-" + idleHash(100), Pathset: Pathset{ID: "ps-" + idleHash(101), BlobHash: idleHash(101)}, Content: "c-" + idleHash(102), ProofHash: idleHash(103), Environment: "je-" + idleHash(104), sealed: true, idle: Retention, protected: now.Add(Retention)}
	return origin, env, now
}

func TestEnvironmentWitnessRejectsUnprovenPRHead(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	ctx := context.Background()
	_, env, now := environmentSecurityFixture()
	pr := replayOrigin()
	if err := store.Publish(ctx, "42", env, pr, now); err != nil {
		t.Fatal(err)
	}
	page, err := store.CandidatesEnvironment(ctx, "42", env.Key, "", env.Environment, now)
	if err != nil || len(page.Candidates) != 0 {
		t.Fatalf("PR without verified head minted witness: %+v %v", page, err)
	}
}

func TestEnvironmentWitnessMustMatchWinner(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	ctx := context.Background()
	origin, env, now := environmentSecurityFixture()
	winner := env
	winner.Environment = ""
	if err := store.Publish(ctx, "42", winner, origin, now); err != nil {
		t.Fatal(err)
	}
	alternate := env
	alternate.ProofHash = idleHash(105)
	if err := store.Publish(ctx, "42", alternate, origin, now); err != nil {
		t.Fatal(err)
	}
	page, err := store.CandidatesEnvironment(ctx, "42", env.Key, "", env.Environment, now)
	if err != nil || len(page.Candidates) != 0 {
		t.Errorf("alternate publication witnessed winner: %+v %v", page, err)
	}
	env.Environment = "je-" + idleHash(106)
	u := Usage{Key: env.Key, Signature: env.Signature, ProofHash: alternate.ProofHash, Environment: env.Environment, witness: &origin, now: func() time.Time { return now }, idle: Retention}
	if err := store.Use(ctx, "42", u, func(map[string]struct{}, time.Time) error { return nil }); err != nil {
		t.Fatal(err)
	}
	page, err = store.CandidatesEnvironment(ctx, "42", env.Key, "", env.Environment, now)
	if err != nil || len(page.Candidates) != 0 {
		t.Fatalf("alternate replay witnessed winner: %+v %v", page, err)
	}
}

// A push that replays or republishes bytes a pull request job produced did not
// run the command, so it cannot make that pass plannable.
func TestEnvironmentWitnessRequiresQualifiedWinner(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	ctx := context.Background()
	origin, env, now := environmentSecurityFixture()
	pr := replayOrigin()
	if err := store.Publish(ctx, "42", env, pr, now); err != nil {
		t.Fatal(err)
	}
	u := Usage{Key: env.Key, Signature: env.Signature, ProofHash: env.ProofHash, Environment: env.Environment, witness: &origin, now: func() time.Time { return now }, idle: Retention}
	if err := store.Use(ctx, "42", u, func(map[string]struct{}, time.Time) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(ctx, "42", env, origin, now); err != nil {
		t.Fatal(err)
	}
	page, err := store.CandidatesEnvironment(ctx, "42", env.Key, "", env.Environment, now)
	if err != nil || len(page.Candidates) != 0 {
		t.Fatalf("unqualified winner gained a witness: %+v %v", page, err)
	}
	// A witness stored before this rule is not served either.
	ref := store.key("42", env.Key).Collection("passes").Doc(env.Signature)
	var row storedPass
	readIdleRow(t, ref, &row)
	row.Environments = []EnvironmentWitness{{ID: env.Environment, Origin: origin}}
	if _, err := ref.Set(ctx, row); err != nil {
		t.Fatal(err)
	}
	page, err = store.CandidatesEnvironment(ctx, "42", env.Key, "", env.Environment, now)
	if err != nil || len(page.Candidates) != 0 {
		t.Fatalf("stored witness served for an unqualified winner: %+v %v", page, err)
	}
}

func TestEnvironmentWitnessClearedOnWinnerRepair(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	ctx := context.Background()
	origin, env, now := environmentSecurityFixture()
	if err := store.Publish(ctx, "42", env, origin, now); err != nil {
		t.Fatal(err)
	}
	ref := store.key("42", env.Key).Collection("passes").Doc(env.Signature)
	var row storedPass
	readIdleRow(t, ref, &row)
	row.LogVerified = nil
	if _, err := ref.Set(ctx, row); err != nil {
		t.Fatal(err)
	}
	repair := env
	repair.sealed = false
	repair.RepairLogless = true
	repair.logConfirmed = true
	repair.ProofHash = idleHash(107)
	if err := store.Publish(ctx, "42", repair, origin, now); err != nil {
		t.Fatal(err)
	}
	row = storedPass{}
	readIdleRow(t, ref, &row)
	if row.Pass.ProofHash != repair.ProofHash || len(row.Environments) != 0 {
		t.Fatalf("repair kept old winner witness: %+v", row)
	}
}

func TestEnvironmentWitnessRejectsPlainMode(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	ctx := context.Background()
	origin, env, now := environmentSecurityFixture()
	env.sealed = false
	if err := store.Publish(ctx, "42", env, origin, now); err != nil {
		t.Fatal(err)
	}
	page, err := store.CandidatesEnvironment(ctx, "42", env.Key, "", env.Environment, now)
	if err != nil || len(page.Candidates) != 0 {
		t.Errorf("plain publication minted witness: %+v %v", page, err)
	}
	env.Key = "sealed"
	env.sealed = true
	if err := store.Publish(ctx, "42", env, origin, now); err != nil {
		t.Fatal(err)
	}
	h := Handler{Index: store}
	if _, err := h.candidatePage(ctx, "42", candidateQuery{Key: env.Key, Environment: env.Environment}, now); err == nil {
		t.Fatal("plain filtered query disclosed witness")
	}
}
