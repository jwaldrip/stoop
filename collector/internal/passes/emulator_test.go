package passes

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/zeebo/blake3"
)

type testVerifier struct{ clock *time.Time }

func (v testVerifier) Verify(_ context.Context, token string) (oidc.Identity, error) {
	parts := strings.Split(token, ":")
	if len(parts) != 2 {
		return oidc.Identity{}, oidc.ErrInvalid
	}
	expiry := v.clock.Add(time.Hour).Unix()
	if parts[1] == "expired" {
		expiry = v.clock.Add(-time.Second).Unix()
	}
	return oidc.Identity{RepositoryID: parts[0], RunID: parts[1], RunAttempt: "1", EventName: "push", Ref: "refs/heads/main", Actor: "tester", JobWorkflowRef: "workflow", WorkflowSHA: "workflow-sha", SHA: "commit-sha", ExpiresAt: expiry}, nil
}
func loopback(t *testing.T, addr string, isURL bool) {
	t.Helper()
	if isURL {
		u, err := url.Parse(addr)
		if err != nil {
			t.Fatal(err)
		}
		addr = u.Host
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("emulator must be loopback: %q", addr)
	}
}
func TestSharedPassEmulators(t *testing.T) {
	fire := os.Getenv("FIRESTORE_EMULATOR_HOST")
	objects := os.Getenv("STORAGE_EMULATOR_HOST")
	if fire == "" || objects == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("both Firestore and storage emulators are required")
		}
		t.Skip("Firestore and storage emulators are required")
	}
	loopback(t, fire, false)
	loopback(t, objects, true)
	ctx := context.Background()
	project := fmt.Sprintf("stoop-pass-test-%d", time.Now().UnixNano())
	db, err := firestore.NewClient(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	storageClient, err := storage.NewClient(ctx, storage.WithJSONReads())
	if err != nil {
		t.Fatal(err)
	}
	defer storageClient.Close()
	bucket := fmt.Sprintf("stoop-test-%d", time.Now().UnixNano())
	if err := storageClient.Bucket(bucket).Create(ctx, project, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	blobs := &GCS{Client: storageClient, Bucket: bucket, ServiceAccount: "test@example.invalid", Sign: func(_ context.Context, _ []byte) ([]byte, error) {
		b := make([]byte, 64)
		_, err := rand.Read(b)
		return b, err
	}}
	h := &Handler{Enabled: true, Verifier: testVerifier{&now}, Index: &Firestore{Client: db}, Blobs: blobs, Allowlist: map[string]bool{"100": true, "200": true}, Now: func() time.Time { return now }}
	call := func(repo, run, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, marshalErr := json.Marshal(body)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+repo+":"+run)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	upload := func(repo, run, hash string, content []byte) {
		t.Helper()
		w := call(repo, run, "POST", "/v1/blobs:missing", map[string]any{"hash": hash, "size": len(content)})
		if w.Code != 200 {
			t.Fatalf("missing: %d %s", w.Code, w.Body.String())
		}
		var signed SignedURL
		if err := json.Unmarshal(w.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		if signed.Exists {
			return
		}
		if signed.URL == nil || signed.Headers["Content-Length"] != fmt.Sprint(len(content)) || signed.Headers["x-goog-if-generation-match"] != "0" {
			t.Fatalf("unsafe signed PUT: %+v", signed)
		}
		u, err := url.Parse(*signed.URL)
		if err != nil || !strings.Contains(u.Path, "/staging/"+repo+"/"+hash) {
			t.Fatalf("wrong PUT scope: %v %v", u, err)
		}
		emulator, err := url.Parse(objects)
		if err != nil {
			t.Fatal(err)
		}
		u.Scheme, u.Host = emulator.Scheme, emulator.Host
		req, err := http.NewRequest(http.MethodPut, u.String(), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range signed.Headers {
			if name != "Content-Length" {
				req.Header.Set(name, value)
			}
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("signed PUT to emulator: %s", response.Status)
		}
	}
	makeEnv := func(key, seed, repo, run string) Envelope {
		t.Helper()
		proof := []byte(fmt.Sprintf(`{"created":%d,"seed":%q}`, now.Unix(), seed))
		hash := fmt.Sprintf("%x", blake3.Sum256(proof))
		upload(repo, run, hash, proof)
		if w := call(repo, run, "POST", "/v1/blobs:finalize", map[string]any{"hash": hash}); w.Code != 204 {
			size, reservationErr := h.Index.Reservation(ctx, repo, hash, now)
			finalizeErr := blobs.Finalize(ctx, repo, hash, size)
			t.Fatalf("finalize: %d reservation=%d %v storage=%v", w.Code, size, reservationErr, finalizeErr)
		}
		duration := uint64(123)
		return Envelope{Key: key, Signature: "s-" + strings.Repeat("a", 64), Pathset: Pathset{ID: "ps-" + strings.Repeat("b", 64), Paths: []PathEntry{{Path: "src/main.go"}}}, Content: "c-" + strings.Repeat("c", 64), ProofHash: hash, Created: uint64(now.Unix()), DurationMS: &duration}
	}
	put := func(repo, run string, env Envelope) {
		t.Helper()
		if w := call(repo, run, "PUT", "/v1/passes", env); w.Code != 204 {
			proof, readErr := blobs.Read(ctx, repo, env.ProofHash, 8<<20)
			storeErr := h.Index.Publish(ctx, repo, env, Origin{RepositoryID: repo, RunID: run, RunAttempt: 1}, now)
			t.Fatalf("publish: %d proof=%s read=%v store=%v", w.Code, proof, readErr, storeErr)
		}
	}
	a := makeEnv("a-command", "A", "100", "11")
	put("100", "11", a)
	raceA := makeEnv("race-command", "race-a", "100", "51")
	raceB := makeEnv("race-command", "race-b", "100", "52")
	results := make(chan int, 2)
	go func() { results <- call("100", "51", "PUT", "/v1/passes", raceA).Code }()
	go func() { results <- call("100", "52", "PUT", "/v1/passes", raceB).Code }()
	if first, second := <-results, <-results; first != 204 || second != 204 {
		t.Fatalf("concurrent publishes: %d, %d", first, second)
	}
	raceDoc, err := db.Collection("repos").Doc("100").Collection("keys").Doc("race-command").Collection("passes").Doc(raceA.Signature).Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var raced storedPass
	if err := raceDoc.DataTo(&raced); err != nil {
		t.Fatal(err)
	}
	if raced.Pass.ProofHash != raceA.ProofHash && raced.Pass.ProofHash != raceB.ProofHash {
		t.Fatalf("unexpected race winner: %+v", raced.Pass)
	}
	if w := call("200", "22", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 404 {
		t.Fatalf("B reading A pathsets: %d", w.Code)
	}
	if w := call("200", "22", "POST", "/v1/blobs:get", map[string]any{"hash": a.ProofHash}); w.Code != 404 {
		t.Fatalf("B reading A blob: %d", w.Code)
	}
	b := makeEnv("b-command", "B", "200", "22")
	put("200", "22", b)
	if w := call("100", "11", "POST", "/v1/pathsets", map[string]any{"key": b.Key}); w.Code != 404 {
		t.Fatalf("A reading B pathsets: %d", w.Code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:get", map[string]any{"hash": b.ProofHash}); w.Code != 404 {
		t.Fatalf("A reading B blob: %d", w.Code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:get", map[string]any{"hash": a.ProofHash}); w.Code != 200 {
		t.Fatalf("A reading own blob: %d", w.Code)
	}
	second := makeEnv(a.Key, "replacement", "100", "33")
	duration := uint64(999)
	second.DurationMS = &duration
	put("100", "33", second)
	ref := db.Collection("repos").Doc("100").Collection("keys").Doc(a.Key).Collection("passes").Doc(a.Signature)
	doc, err := ref.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var stored storedPass
	if err := doc.DataTo(&stored); err != nil {
		t.Fatal(err)
	}
	if stored.Pass.ProofHash != a.ProofHash || stored.Pass.Origin.RunID != "11" || stored.Pass.Origin.RepositoryID != "100" || stored.Pass.Origin.JobWorkflowRef != "workflow" || stored.Pass.Origin.WorkflowSHA != "workflow-sha" || stored.Pass.Origin.SHA != "commit-sha" || stored.Pass.Origin.Actor != "tester" || stored.DurationMS == nil || *stored.DurationMS != 999 {
		t.Fatalf("first writer changed: %+v", stored)
	}
	if w := call("100", "33", "POST", "/v1/contradictions", map[string]any{"key": a.Key, "signature": a.Signature}); w.Code != 204 {
		t.Fatalf("contradiction: %d", w.Code)
	}
	find := map[string]any{"key": a.Key, "probes": []Probe{{Pathset: a.Pathset.ID, Content: a.Content}}}
	w := call("100", "11", "POST", "/v1/passes:find", find)
	var found struct {
		Passes []Pass `json:"passes"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &found) != nil || len(found.Passes) != 1 || found.Passes[0].ContestedBy == nil || found.Passes[0].ContestedBy.RunID != "33" {
		t.Fatalf("contested response: %d %s", w.Code, w.Body.String())
	}
	future := a
	future.Created += 3600
	if w := call("100", "11", "PUT", "/v1/passes", future); w.Code != 400 {
		t.Fatalf("future proof: %d", w.Code)
	}
	old := a
	old.Created -= 3600
	if w := call("100", "11", "PUT", "/v1/passes", old); w.Code != 400 {
		t.Fatalf("old proof: %d", w.Code)
	}
	badHash := fmt.Sprintf("%x", blake3.Sum256([]byte("good")))
	upload("100", "11", badHash, []byte("evil"))
	if w := call("100", "11", "POST", "/v1/blobs:finalize", map[string]any{"hash": badHash}); w.Code != 422 {
		t.Fatalf("wrong blob hash: %d", w.Code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:get", map[string]any{"hash": badHash}); w.Code != 404 {
		t.Fatalf("mismatched blob was promoted: %d", w.Code)
	}
	if _, err := storageClient.Bucket(bucket).Object(stageName("100", badHash)).NewReader(ctx); err == nil {
		t.Fatal("bad staging object was not deleted")
	}
	if w := call("300", "1", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 404 {
		t.Fatalf("not allowlisted: %d", w.Code)
	}
	if w := call("100", "expired", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 401 {
		t.Fatalf("expired token: %d", w.Code)
	}
	h.Enabled = false
	if w := call("100", "11", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 410 {
		t.Fatalf("disabled: %d", w.Code)
	}
	h.Enabled = true
	now = now.Add(Retention + time.Second)
	if w := call("100", "11", "POST", "/v1/passes:find", find); w.Code != 404 {
		t.Fatalf("expired contested pass: %d", w.Code)
	}
	fresh := makeEnv(a.Key, "fresh", "100", "44")
	put("100", "44", fresh)
	w = call("100", "44", "POST", "/v1/passes:find", find)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &found) != nil || len(found.Passes) != 1 || found.Passes[0].ContestedBy != nil {
		t.Fatalf("new pass remained contested: %d %s", w.Code, w.Body.String())
	}
	for i := range 16 {
		hash := fmt.Sprintf("%064x", i)
		if err := h.Index.Reserve(ctx, "999", hash, MaxBlobSize, now); err != nil {
			t.Fatalf("reservation %d: %v", i, err)
		}
	}
	if err := h.Index.Reserve(ctx, "999", fmt.Sprintf("%064x", 16), 1, now); err != ErrQuota {
		t.Fatalf("quota did not refuse excess bytes: %v", err)
	}
	if err := h.Index.Reserve(ctx, "999", fmt.Sprintf("%064x", 16), 1, now.Add(10*24*time.Hour)); err != nil {
		t.Fatalf("expired quota did not release: %v", err)
	}
}
