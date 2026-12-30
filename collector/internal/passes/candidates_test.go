package passes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func TestCandidateDiscoveryEmulator(t *testing.T) {
	fire := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if fire == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("Firestore emulator is required")
		}
		t.Skip("Firestore emulator is required")
	}
	loopback(t, fire, false)
	ctx := context.Background()
	project := fmt.Sprintf("stoop-candidates-%d", time.Now().UnixNano())
	db, err := firestore.NewClient(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	index := &Firestore{Client: db}
	h := &Handler{Enabled: true, Verifier: testVerifier{&now}, Index: index, Blobs: &GCS{}, Allowlist: map[string]*int64{"100": nil, "200": nil}, Now: func() time.Time { return now }}
	call := func(repo, token, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(data))
		r.Header.Set("Authorization", "Bearer "+repo+":"+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	signature := func(i int) string { return fmt.Sprintf("s-%064x", i) }
	pathHash := strings.Repeat("b", 64)
	content := "c-" + strings.Repeat("c", 64)
	collection := db.Collection("repos").Doc("100").Collection("keys").Doc("paged").Collection("passes")
	for i := range 36 {
		expires := now.Add(Retention)
		if i < 16 {
			expires = now.Add(-time.Second)
		} else if i == 16 {
			expires = now
		}
		pass := Pass{Signature: signature(i), ProofHash: fmt.Sprintf("%064x", i+100), Origin: Origin{RunID: "11", RunAttempt: 1}}
		if _, err := collection.Doc(pass.Signature).Set(ctx, storedPass{Pass: pass, Pathset: "ps-" + pathHash, Content: content, ExpireAt: expires}); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("ordered pages include empty filtered page", func(t *testing.T) {
		var cursor any
		wantLengths := []int{0, 15, 4}
		wantCursors := []any{signature(15), signature(31), nil}
		for pageNumber := range wantLengths {
			w := call("100", "11", "POST", "/v1/passes:candidates", map[string]any{"key": "paged", "cursor": cursor})
			var page struct {
				Candidates []map[string]any `json:"candidates"`
				NextCursor any              `json:"next_cursor"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
				t.Fatalf("candidate page %d: %d %s", pageNumber, w.Code, w.Body.String())
			}
			var fields map[string]any
			if json.Unmarshal(w.Body.Bytes(), &fields) != nil || fields["candidates"] == nil {
				t.Fatalf("missing candidates array: %s", w.Body.String())
			}
			if _, ok := fields["next_cursor"]; !ok || len(page.Candidates) != wantLengths[pageNumber] || page.NextCursor != wantCursors[pageNumber] {
				t.Fatalf("candidate page %d: %s", pageNumber, w.Body.String())
			}
			for i, candidate := range page.Candidates {
				position := 16*pageNumber + i
				if pageNumber == 1 {
					position++
				}
				pathset, ok := candidate["pathset"].(map[string]any)
				if !ok || candidate["signature"] != signature(position) || candidate["proof_hash"] != fmt.Sprintf("%064x", position+100) || candidate["content"] != content || pathset["id"] != "ps-"+pathHash || pathset["blob_hash"] != pathHash {
					t.Fatalf("incorrect candidate: %#v", candidate)
				}
				if value, exists := candidate["contested_by"]; !exists || value != nil {
					t.Fatalf("missing explicit clear contest: %#v", candidate)
				}
			}
			cursor = page.NextCursor
		}
	})
	t.Run("contest remains visible after duplicate publication", func(t *testing.T) {
		origin := Origin{RunID: "33", RunAttempt: 1}
		if err := index.Contradict(ctx, "100", "paged", signature(17), origin, now); err != nil {
			t.Fatal(err)
		}
		duplicate := Envelope{Key: "paged", Signature: signature(17), ProofHash: strings.Repeat("d", 64), Pathset: Pathset{ID: "ps-" + pathHash, BlobHash: pathHash}, Content: content}
		if err := index.Publish(ctx, "100", duplicate, Origin{RunID: "99", RunAttempt: 1}, now); err != nil {
			t.Fatal(err)
		}
		w := call("100", "11", "POST", "/v1/passes:candidates", map[string]any{"key": "paged", "cursor": signature(16)})
		var page struct {
			Candidates []struct {
				Signature   string  `json:"signature"`
				ProofHash   string  `json:"proof_hash"`
				Origin      Origin  `json:"origin"`
				ContestedBy *Origin `json:"contested_by"`
			} `json:"candidates"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Candidates) == 0 {
			t.Fatalf("contested candidate: %d %s", w.Code, w.Body.String())
		}
		got := page.Candidates[0]
		if got.Signature != signature(17) || got.ProofHash != fmt.Sprintf("%064x", 117) || got.Origin.RunID != "11" || got.ContestedBy == nil || got.ContestedBy.RunID != "33" {
			t.Fatalf("lost first writer or contest: %+v", got)
		}
	})
	t.Run("reject malformed discovery and isolate repositories", func(t *testing.T) {
		for _, body := range []any{
			map[string]any{"key": "../bad"},
			map[string]any{"key": "paged", "cursor": ""},
			map[string]any{"key": "paged", "cursor": "s-ABC"},
			map[string]any{"key": "paged", "cursor": 1},
			map[string]any{"key": "paged", "probes": []any{}},
		} {
			if w := call("100", "11", "POST", "/v1/passes:candidates", body); w.Code != 400 {
				t.Errorf("invalid body %#v returned %d: %s", body, w.Code, w.Body.String())
			}
		}
		if w := call("100", "11", "GET", "/v1/passes:candidates", map[string]any{"key": "paged"}); w.Code != 405 {
			t.Errorf("wrong method returned %d", w.Code)
		}
		if w := call("300", "11", "POST", "/v1/passes:candidates", map[string]any{"key": "paged"}); w.Code != 404 {
			t.Errorf("denied tenant returned %d", w.Code)
		}
		if w := call("100", "expired", "POST", "/v1/passes:candidates", map[string]any{"key": "paged"}); w.Code != 401 {
			t.Errorf("expired identity returned %d", w.Code)
		}
		w := call("200", "22", "POST", "/v1/passes:candidates", map[string]any{"key": "paged"})
		var isolated struct {
			Candidates []json.RawMessage `json:"candidates"`
			NextCursor *string           `json:"next_cursor"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &isolated) != nil || isolated.Candidates == nil || len(isolated.Candidates) != 0 || isolated.NextCursor != nil || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("isolated empty tenant: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("find empty is distinct from denied tenant", func(t *testing.T) {
		probe := map[string]any{"key": "paged", "probes": []Probe{{Pathset: "ps-" + pathHash, Content: "c-" + strings.Repeat("d", 64)}}}
		w := call("100", "11", "POST", "/v1/passes:find", probe)
		var result struct {
			Passes []Pass `json:"passes"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Passes == nil || len(result.Passes) != 0 {
			t.Errorf("admitted empty find: %d %s", w.Code, w.Body.String())
		}
		if w := call("300", "11", "POST", "/v1/passes:find", probe); w.Code != 404 {
			t.Errorf("denied find returned %d", w.Code)
		}
	})
	t.Run("same key remains repository scoped", func(t *testing.T) {
		other := storedPass{Pass: Pass{Signature: signature(17), ProofHash: strings.Repeat("e", 64), Origin: Origin{RunID: "22", RunAttempt: 1}}, Pathset: "ps-" + pathHash, Content: content, ExpireAt: now.Add(Retention)}
		ref := db.Collection("repos").Doc("200").Collection("keys").Doc("paged").Collection("passes").Doc(signature(17))
		if _, err := ref.Set(ctx, other); err != nil {
			t.Fatal(err)
		}
		w := call("200", "22", "POST", "/v1/passes:candidates", map[string]any{"key": "paged"})
		var page struct {
			Candidates []struct {
				Signature string `json:"signature"`
				ProofHash string `json:"proof_hash"`
			} `json:"candidates"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Candidates) != 1 || page.Candidates[0].Signature != signature(17) || page.Candidates[0].ProofHash != other.Pass.ProofHash {
			t.Fatalf("other repository candidate: %d %s", w.Code, w.Body.String())
		}
		w = call("100", "11", "POST", "/v1/passes:candidates", map[string]any{"key": "paged", "cursor": signature(16)})
		if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte(other.Pass.ProofHash)) {
			t.Fatalf("repository data crossed boundary: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("batch pages match scoped single lookups", func(t *testing.T) {
		after := signature(15)
		entries := []candidateQuery{{Key: "paged", Cursor: &after}, {Key: "empty"}}
		for _, repo := range []string{"100", "200"} {
			w := idleRequest(t, h, repo, "POST", batchCandidatesPath, map[string]any{"entries": entries}, 200)
			compareBatchPages(t, h, repo, entries, w)
		}
	})
	t.Run("sealed GitHub producers keep their own checkout evidence", func(t *testing.T) {
		github := func(run, check, event, ref, actor, sha string) ciauth.Identity {
			workflow := "example/widgets/.github/workflows/ci.yml@" + ref
			return ciauth.Identity{
				Provider: ciauth.GitHub, Issuer: "https://token.actions.githubusercontent.com", Trusted: true,
				Tenant: "100", RunID: run, RunAttempt: 1, JobID: check, ExpiresAt: now.Add(time.Hour).Unix(),
				Event: event, Ref: ref, Actor: actor, Config: workflow, JobWorkflowRef: workflow, SHA: sha, WorkflowSHA: sha,
			}
		}
		push := github("101", "501", "push", "refs/heads/main", "developer", strings.Repeat("a", 40))
		pr := github("102", "502", "pull_request", "refs/pull/17/merge", "developer", strings.Repeat("b", 40))
		pr.RunAttempt = 2
		group := github("103", "503", "merge_group", "refs/heads/gh-readonly-queue/main/pr-17-"+push.SHA, "queue-app[bot]", strings.Repeat("c", 40))
		mismatch := pr
		mismatch.RunID, mismatch.JobID, mismatch.WorkflowSHA = "104", "504", push.SHA
		other := push
		other.Tenant, other.RunID, other.JobID = "200", "105", "505"
		ids := tenantVerifier{}
		for _, id := range []ciauth.Identity{push, pr, group, mismatch, other} {
			ids[id.Tenant+":"+id.RunID] = id
		}
		objects := map[string][]byte{idleHash(7): nil, idleHash(8): nil}
		plain := h
		defer func() { h = plain }()
		h = &Handler{
			Enabled: true, Sealed: true, Verifier: ids, Index: index, Now: plain.Now, Allowlist: plain.Allowlist,
			Blobs: &sealedBlobs{objects: map[string]map[string][]byte{"100": objects}},
		}
		body := sealedPublication(now)
		publish := func(id ciauth.Identity, n int) {
			t.Helper()
			sealed := idleHash(n + 100)
			objects[sealed] = nil
			body["proof_hash"], body["sealed_proof"] = idleHash(n), sealed
			body["blobs"] = []string{sealed, idleHash(7), idleHash(8)}
			if w := call(id.Tenant, id.RunID, "PUT", "/v1/passes", body); w.Code != 204 {
				t.Fatalf("publish run %s: %d %s", id.RunID, w.Code, w.Body.String())
			}
		}
		read := func(id ciauth.Identity) []candidateResponse {
			t.Helper()
			w := call(id.Tenant, id.RunID, "POST", "/v1/passes:candidates", map[string]any{"key": body["key"]})
			var page candidatePageResponse
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Candidates == nil || page.NextCursor != nil {
				t.Fatalf("sealed candidates: %d %s", w.Code, w.Body.String())
			}
			return page.Candidates
		}

		// One input signature, distinct commits. A later queue run must not
		// replace the PR's synthetic SHA or associate it with another check.
		publish(push, 10)
		publish(pr, 11)
		publish(mismatch, 12)
		publish(group, 13)
		if got := read(other); len(got) != 0 {
			t.Fatalf("another tenant saw producers: %+v", got)
		}
		got := read(group)
		if len(got) != 1 || got[0].Signature != body["signature"] || got[0].ContestedBy != nil || len(got[0].Producers) != 3 {
			t.Fatalf("expected one uncontested signature with three alternates: %+v", got)
		}
		row := got[0]
		check := func(id ciauth.Identity, n int, origin Origin, hash string, checkout *candidateCheckout) {
			t.Helper()
			if origin.RunID != id.RunID || origin.RunAttempt != id.RunAttempt || hash != idleHash(n) {
				t.Fatalf("wrong receipt for run %s: %+v %s", id.RunID, origin, hash)
			}
			if id == pr {
				if checkout == nil || checkout.SHA != pr.SHA || checkout.JobID != pr.JobID {
					t.Fatalf("wrong synthetic checkout for PR attempt %d: %+v", pr.RunAttempt, checkout)
				}
			} else if checkout != nil {
				t.Fatalf("run %s acquired PR checkout evidence: %+v", id.RunID, checkout)
			}
		}
		check(push, 10, row.Origin, row.ProofHash, row.PRCheckout)
		for i, id := range []ciauth.Identity{group, mismatch, pr} {
			p := row.Producers[i]
			check(id, 13-i, p.Origin, p.ProofHash, p.PRCheckout)
		}

		veto := map[string]any{"key": body["key"], "signature": body["signature"]}
		if w := call(pr.Tenant, pr.RunID, "POST", "/v1/contradictions", veto); w.Code != 204 {
			t.Fatalf("contradiction: %d %s", w.Code, w.Body.String())
		}
		publish(group, 14)
		got = read(push)
		if len(got) != 1 || got[0].ContestedBy == nil || got[0].ContestedBy.RunID != pr.RunID || got[0].ContestedBy.RunAttempt != pr.RunAttempt || len(got[0].Producers) != 3 {
			t.Fatalf("later publication bypassed PR veto: %+v", got)
		}
	})
	t.Run("corrupt stored rows fail wide", func(t *testing.T) {
		bad := storedPass{Pass: Pass{Signature: signature(1), ProofHash: strings.Repeat("a", 64), Origin: Origin{RunID: "11", RunAttempt: 1}}, Pathset: "bad", Content: content, ExpireAt: now.Add(Retention)}
		ref := db.Collection("repos").Doc("100").Collection("keys").Doc("corrupt").Collection("passes").Doc(bad.Pass.Signature)
		if _, err := ref.Set(ctx, bad); err != nil {
			t.Fatal(err)
		}
		if w := call("100", "11", "POST", "/v1/passes:candidates", map[string]any{"key": "corrupt"}); w.Code == 200 {
			t.Fatalf("corrupt row was accepted: %s", w.Body.String())
		}
	})
	t.Run("disabled service refuses discovery", func(t *testing.T) {
		h.Enabled = false
		defer func() { h.Enabled = true }()
		if w := call("100", "11", "POST", "/v1/passes:candidates", map[string]any{"key": "paged"}); w.Code != 410 {
			t.Fatalf("disabled candidate discovery returned %d", w.Code)
		}
	})
}
