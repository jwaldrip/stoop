package passes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func replayOrigin() Origin {
	o := validCheckoutOrigin()
	o.Repository = "private-owner/private-repo"
	return o
}

func TestReplayOriginAdmission(t *testing.T) {
	valid := replayOrigin()
	for _, tc := range []struct {
		name   string
		change func(*Origin)
		want   bool
	}{
		{"pull request", func(*Origin) {}, true},
		{"push", func(o *Origin) {
			o.Event = "push"
			o.Ref = "refs/heads/main"
			o.ConfigRef = "private-owner/private-repo/.github/workflows/private.yml@" + o.Ref
			o.Actor = ""
		}, true},
		{"merge group", func(o *Origin) {
			o.Event = "merge_group"
			o.Ref = "refs/heads/gh-readonly-queue/main/pr-1"
			o.ConfigRef = "private-owner/private-repo/.github/workflows/private.yml@" + o.Ref
		}, true},
		{"wrong repository", func(o *Origin) { o.Repository = "other/repo" }, false},
		{"missing repository", func(o *Origin) { o.Repository = "" }, false},
		{"wrong tenant", func(o *Origin) { o.RepositoryID = "43" }, false},
		{"delegated workflow", func(o *Origin) { o.JobWorkflowRef = "other/repo/.github/workflows/test.yml@main" }, false},
		{"own reusable workflow", func(o *Origin) { o.JobWorkflowRef = o.Repository + "/.github/workflows/test.yml@refs/heads/main" }, true},
		{"wrong provider", func(o *Origin) { o.Provider = ciauth.GitLab }, false},
		{"wrong issuer", func(o *Origin) { o.Issuer = "https://invalid" }, false},
		{"bad run", func(o *Origin) { o.RunID = "x" }, false},
		{"bad attempt", func(o *Origin) { o.RunAttempt = 0 }, false},
		{"bad check", func(o *Origin) { o.JobID = "0" }, false},
		{"bad sha", func(o *Origin) { o.SHA = strings.Repeat("A", 40) }, false},
		{"any actor", func(o *Origin) { o.Actor = "dependabot[bot]" }, true},
		{"any event", func(o *Origin) { o.Event = "workflow_dispatch" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := valid
			tc.change(&o)
			if (replayCheckoutForOrigin(o, "42") != nil) != tc.want {
				t.Fatalf("unexpected admission: %+v", o)
			}
		})
	}
	legacy := valid
	legacy.Repository = ""
	if recordedCheckoutForOrigin(legacy, "42", "PRIVATE-OWNER/PRIVATE-REPO") == nil {
		t.Fatal("legacy winner was rejected")
	}
	if recordedCheckoutForOrigin(legacy, "42", "other/repo") != nil || recordedCheckoutForOrigin(legacy, "43", valid.Repository) != nil {
		t.Fatal("legacy winner was bound to the wrong repository")
	}
}

type replayUseIndex struct {
	Index
	last Usage
}

func (i *replayUseIndex) AllowUse(context.Context, string, time.Time) (bool, error) { return true, nil }
func (i *replayUseIndex) Use(_ context.Context, _ string, u Usage, _ func(map[string]struct{}, time.Time) error) error {
	i.last = u
	return nil
}

func TestReplayUseRequiresExplicitSealedAuthenticatedIdentity(t *testing.T) {
	now := time.Now()
	o := replayOrigin()
	id := ciauth.Identity{Trusted: true, Provider: o.Provider, Tenant: o.RepositoryID, Repository: o.Repository, RunID: o.RunID, RunAttempt: o.RunAttempt, Issuer: o.Issuer, Config: o.ConfigRef, JobWorkflowRef: o.JobWorkflowRef, Ref: o.Ref, SHA: o.SHA, WorkflowSHA: o.WorkflowSHA, Event: o.Event, Actor: o.Actor, JobID: o.JobID, ExpiresAt: now.Add(time.Hour).Unix()}
	for _, tc := range []struct {
		name                  string
		sealed, replay, valid bool
	}{
		{"marked sealed", true, true, true}, {"unmarked", true, false, true}, {"plain", false, true, true}, {"invalid identity", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index := &replayUseIndex{}
			identity := id
			if !tc.valid {
				identity.Repository = "wrong/repo"
			}
			h := Handler{Enabled: true, Sealed: tc.sealed, Verifier: tenantVerifier{"token": identity}, Index: index, Blobs: tenantBlobs{}, Allowlist: map[string]*int64{"42": nil}, Now: func() time.Time { return now }}
			key := "plain"
			if tc.sealed {
				key = "sk1-" + strings.Repeat("a", 64)
			}
			body, _ := json.Marshal(Usage{Key: key, Signature: "s-" + strings.Repeat("b", 64), ProofHash: strings.Repeat("c", 64), Replay: tc.replay})
			r := httptest.NewRequest(http.MethodPost, "/v1/passes:use", bytes.NewReader(body))
			r.Header.Set("Authorization", "Bearer token")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 204 || (index.last.reuse != nil) != (tc.sealed && tc.replay && tc.valid) {
				t.Fatalf("status %d reuse %#v", w.Code, index.last.reuse)
			}
		})
	}
}

func TestReplayCandidateProjectionAndPrivacy(t *testing.T) {
	origin := replayOrigin()
	origin.Repository = "" // previously recorded winner
	witness := replayOrigin()
	witness.RunID = "13"
	witness.JobID = "456"
	proof := strings.Repeat("c", 64)
	page := CandidatePage{Candidates: []Candidate{{Pass: Pass{ProofHash: proof, Origin: origin}, Reuses: []Reuse{{Origin: witness, ProofHash: proof}}}}}
	encoded, err := json.Marshal(sealedCandidatePage(page, "42"))
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Candidates []struct {
			RecordedCheckout *candidateCheckout `json:"recorded_checkout"`
			Reuses           []struct {
				Origin struct {
					RunID      string `json:"run_id"`
					RunAttempt int64  `json:"run_attempt"`
				} `json:"origin"`
				ProofHash string            `json:"proof_hash"`
				Checkout  candidateCheckout `json:"checkout"`
			} `json:"reuses"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].RecordedCheckout == nil || result.Candidates[0].RecordedCheckout.JobID != origin.JobID || len(result.Candidates[0].Reuses) != 1 || result.Candidates[0].Reuses[0].Origin.RunID != "13" || result.Candidates[0].Reuses[0].ProofHash != proof || result.Candidates[0].Reuses[0].Checkout.JobID != "456" {
		t.Fatalf("bad projection: %s", encoded)
	}
	for _, private := range []string{"private-owner", "private-repo", "private-actor", "repository_id", "job_workflow_ref"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatalf("leaked %s", private)
		}
	}
	plain, _ := json.Marshal(page)
	if bytes.Contains(plain, []byte("reuses")) || bytes.Contains(plain, []byte("recorded_checkout")) {
		t.Fatal("plain candidates disclose witness")
	}
	for _, mutate := range []func(*Candidate){func(c *Candidate) {
		c.Origin.ConfigRef = strings.Replace(c.Origin.ConfigRef, "private-owner", "other", 1)
	}, func(c *Candidate) { c.Origin.JobID = "" }, func(c *Candidate) { c.ContestedBy = &witness }, func(c *Candidate) { c.Reuses[0].ProofHash = strings.Repeat("d", 64) }} {
		candidate := page.Candidates[0]
		candidate.Reuses = append([]Reuse(nil), candidate.Reuses...)
		mutate(&candidate)
		out := sealedCandidatePage(CandidatePage{Candidates: []Candidate{candidate}}, "42").Candidates[0]
		if len(out.Reuses) != 0 || out.RecordedCheckout != nil {
			t.Fatalf("invalid witness exposed: %+v", out)
		}
	}
}

func TestReplaySealedSingleAndBatchCandidates(t *testing.T) {
	now := time.Now()
	original := replayOrigin()
	original.Repository = ""
	witness := replayOrigin()
	witness.RunID, witness.JobID = "13", "456"
	proof := strings.Repeat("c", 64)
	page := CandidatePage{Candidates: []Candidate{{Pass: Pass{ProofHash: proof, Origin: original}, Reuses: []Reuse{{Origin: witness, ProofHash: proof}}}}}
	id := ciauth.Identity{Trusted: true, Tenant: "42", RunID: "1", RunAttempt: 1, ExpiresAt: now.Add(time.Hour).Unix()}
	h := Handler{Enabled: true, Sealed: true, Verifier: tenantVerifier{"token": id}, Index: checkoutIndex{page: page}, Blobs: tenantBlobs{}, Allowlist: map[string]*int64{"42": nil}, Now: func() time.Time { return now }}
	key := "sk1-" + strings.Repeat("a", 64)
	for _, tc := range []struct{ path, body string }{
		{"/v1/passes:candidates", `{"key":"` + key + `"}`},
		{batchCandidatesPath, `{"entries":[{"key":"` + key + `"}]}`},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"recorded_checkout"`) || !strings.Contains(w.Body.String(), `"reuses"`) || strings.Contains(w.Body.String(), "private-owner") {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body.String())
		}
	}
}

func TestReplayWitnessBoundAndDeduplicated(t *testing.T) {
	proof := strings.Repeat("a", 64)
	origin := replayOrigin()
	item := storedPass{Pass: Pass{ProofHash: proof}}
	for n := 1; n <= 20; n++ {
		origin.JobID = fmt.Sprint(n)
		next, err := mergeReuses(item, origin, proof)
		if err != nil {
			t.Fatal(err)
		}
		item.Reuses = next
	}
	if len(item.Reuses) != 16 || item.Reuses[0].Origin.JobID != "20" || item.Reuses[15].Origin.JobID != "5" {
		t.Fatalf("unexpected witnesses: %+v", item.Reuses)
	}
	origin.JobID = "10"
	next, err := mergeReuses(item, origin, proof)
	if err != nil || len(next) != 16 || next[0].Origin.JobID != "10" {
		t.Fatalf("duplicate not promoted: %+v %v", next, err)
	}
	item.Reuses = append(item.Reuses, item.Reuses[0])
	if _, err := mergeReuses(item, origin, proof); err != ErrInvalid {
		t.Fatalf("invalid stored witnesses accepted: %v", err)
	}
}

func TestReplayPersistenceEmulator(t *testing.T) {
	addr := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if addr == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("Firestore emulator is required")
		}
		t.Skip("Firestore emulator is required")
	}
	loopback(t, addr, false)
	ctx := context.Background()
	db, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-replay-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &Firestore{Client: db}
	// Compare expiry at Firestore's persisted precision, including on
	// platforms whose wall clock supplies sub-microsecond timestamps.
	now := time.Now().UTC().Truncate(time.Microsecond)
	proof := strings.Repeat("a", 64)
	sig := "s-" + strings.Repeat("b", 64)
	key := "sk1-" + strings.Repeat("c", 64)
	winner := replayOrigin()
	winner.Repository = ""
	item := storedPass{Pass: Pass{Signature: sig, ProofHash: proof, Origin: winner}, Pathset: "ps-" + strings.Repeat("d", 64), Content: "c-" + strings.Repeat("e", 64), ExpireAt: now.Add(time.Hour)}
	ref := store.key("42", key).Collection("passes").Doc(sig)
	if _, err := ref.Set(ctx, item); err != nil {
		t.Fatal(err)
	}
	witness := replayOrigin()
	witness.RunID = "13"
	witness.JobID = "456"
	u := Usage{Key: key, Signature: sig, ProofHash: proof, idle: Retention, now: func() time.Time { return now }, reuse: &witness}
	if err := store.Use(ctx, "42", u, func(map[string]struct{}, time.Time) error { t.Fatal("untracked pass must not renew"); return nil }); err != nil {
		t.Fatal(err)
	}
	var got storedPass
	readIdleRow(t, ref, &got)
	if len(got.Reuses) != 1 || !got.ExpireAt.Equal(item.ExpireAt) || got.Pass != item.Pass {
		t.Fatalf("unexpected updated row: %+v", got)
	}
	alternate := strings.Repeat("f", 64)
	producer := winner
	producer.RunID = "99"
	if _, err := ref.Update(ctx, []firestore.Update{{Path: "producers", Value: []Producer{{Origin: producer, ProofHash: alternate}}}}); err != nil {
		t.Fatal(err)
	}
	witness.JobID = "457"
	u.ProofHash = alternate
	if err := store.Use(ctx, "42", u, func(map[string]struct{}, time.Time) error { return nil }); err != nil {
		t.Fatal(err)
	}
	readIdleRow(t, ref, &got)
	if len(got.Reuses) != 1 || got.Reuses[0].Origin.JobID != "456" {
		t.Fatal("alternate producer minted a witness")
	}
	u.ProofHash = proof
	if _, err := ref.Update(ctx, []firestore.Update{{Path: "pass.contested_by", Value: witness}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Use(ctx, "42", u, func(map[string]struct{}, time.Time) error { return nil }); err != ErrConflict {
		t.Fatalf("contested replay: %v", err)
	}
	if _, err := ref.Set(ctx, item); err != nil {
		t.Fatal(err)
	}
	now = item.ExpireAt
	if err := store.Use(ctx, "42", u, func(map[string]struct{}, time.Time) error { return nil }); err != ErrNotFound {
		t.Fatalf("expired replay: %v", err)
	}
	item.Reuses = []Reuse{{Origin: witness, ProofHash: proof}}
	if _, err := ref.Set(ctx, item); err != nil {
		t.Fatal(err)
	}
	env := Envelope{Key: key, Signature: sig, Pathset: Pathset{ID: item.Pathset, BlobHash: item.Pathset[3:]}, Content: item.Content, ProofHash: proof, idle: Retention}
	if err := store.Publish(ctx, "42", env, replayOrigin(), now); err != nil {
		t.Fatal(err)
	}
	// Firestore leaves fields absent from a document untouched in the destination.
	var replacement storedPass
	readIdleRow(t, ref, &replacement)
	if replacement.Pass.Origin != replayOrigin() || !replacement.ExpireAt.After(now) || len(replacement.Reuses) != 0 {
		t.Fatal("the replacement must be a new live pass with no replay witnesses")
	}
	if err := store.registerReuse(ctx, "42", u, item); err != ErrNotFound {
		t.Fatalf("replacement inherited stale witness: %v", err)
	}
}
