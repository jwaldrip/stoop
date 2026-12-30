package passes

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/zeebo/blake3"
	"google.golang.org/api/googleapi"
)

type (
	testVerifier struct{ clock *time.Time }
	verifierFunc func(context.Context, string) (ciauth.Identity, error)
)

func (f verifierFunc) Verify(ctx context.Context, token string) (ciauth.Identity, error) {
	return f(ctx, token)
}

func (v testVerifier) Verify(_ context.Context, token string) (ciauth.Identity, error) {
	parts := strings.Split(token, ":")
	if len(parts) != 2 {
		return ciauth.Identity{}, oidc.ErrInvalid
	}
	expiry := v.clock.Add(time.Hour).Unix()
	if parts[1] == "expired" {
		expiry = v.clock.Add(-time.Second).Unix()
	}
	return ciauth.Identity{Trusted: true, Tenant: parts[0], RunID: parts[1], RunAttempt: 1, Event: "push", Ref: "refs/heads/main", Actor: "tester", JobWorkflowRef: "workflow", WorkflowSHA: "workflow-sha", SHA: "commit-sha", ExpiresAt: expiry}, nil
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

func quotaTestDB(t *testing.T) *firestore.Client {
	t.Helper()
	fire := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if fire == "" {
		t.Skip("Firestore emulator is required")
	}
	loopback(t, fire, false)
	db, err := firestore.NewClient(t.Context(), fmt.Sprintf("stoop-rate-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestFirestoreOptionalQuotas(t *testing.T) {
	ctx := t.Context()
	store := &Firestore{Client: quotaTestDB(t)}
	now := time.Now().UTC().Truncate(time.Second)
	const repo = "42"
	h := &Handler{
		Enabled: true, Verifier: testVerifier{&now}, Index: store, Blobs: &sealedBlobs{},
		Allowlist: map[string]*int64{repo: nil}, Now: func() time.Time { return now },
		// Saturate the queue so only immediate admissions can run.
		waiters: ordinarySlots,
	}
	find := map[string]string{"key": "test"}
	for range 61 {
		idleRequest(t, h, repo, "POST", "/v1/passes:find", find, 200)
	}
	idleRequest(t, h, repo, "POST", batchCandidatesPath, map[string]any{"entries": batchEntries(2)}, 200)
	use := Usage{Key: "test", Signature: "s-" + idleHash(1), ProofHash: idleHash(2)}
	idleRequest(t, h, repo, "POST", "/v1/passes:use", use, 404)
	idleRequest(t, h, "43", "POST", "/v1/passes:find", find, 404)

	const missing = "/v1/blobs:missing"
	for i := range 17 {
		idleRequest(t, h, repo, "POST", missing, map[string]any{"hash": idleHash(i), "size": MaxBlobSize}, 200)
	}
	idleRequest(t, h, repo, "POST", missing, map[string]any{"hash": idleHash(17), "size": MaxBlobSize + 1}, 413)
	first, err := store.Reservation(ctx, repo, idleHash(0), now)
	if err != nil || first.UploadID == "" || first.Size != MaxBlobSize || !first.SignedUntil.Equal(now.Add(5*time.Minute)) || !first.ExpireAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("uncapped reservation: %+v, error %v", first, err)
	}
	retry, err := store.Reserve(ctx, repo, idleHash(0), MaxBlobSize, nil, now.Add(time.Minute))
	if err != nil || retry != first {
		t.Fatalf("reservation changed on retry: %+v, error %v", retry, err)
	}
	if _, err := store.Reserve(ctx, repo, idleHash(0), 1, nil, now); err != ErrConflict {
		t.Fatalf("conflicting size accepted: %v", err)
	}
	if _, err := store.Reservation(ctx, repo, idleHash(0), first.ExpireAt); err != ErrNotFound {
		t.Fatalf("expired reservation accepted: %v", err)
	}
	quotas := store.repo(repo).Collection("quota")
	if docs, err := quotas.Documents(ctx).GetAll(); err != nil || len(docs) != 0 {
		t.Fatalf("uncapped tenant: %d quota documents, error %v", len(docs), err)
	}
	// A stale, unreadable ledger must not prevent a new reservation.
	if _, err := quotas.Doc("uploads").Set(ctx, map[string]any{"days": "invalid"}); err != nil {
		t.Fatal(err)
	}
	idleRequest(t, h, repo, "POST", missing, map[string]any{"hash": idleHash(17), "size": 1}, 200)

	// The request rate is independent of the repository's byte allowance.
	h.Index = &Firestore{Client: store.Client, RequestsPerSecond: 1}
	for range 60 {
		idleRequest(t, h, repo, "POST", "/v1/passes:find", find, 200)
	}
	w := idleRequest(t, h, repo, "POST", "/v1/passes:find", find, 429)
	if strings.TrimSpace(w.Body.String()) != `{"refusal":"admission"}` {
		t.Fatalf("unexpected refusal: %s", w.Body)
	}
}

func TestFirestoreConfiguredRefill(t *testing.T) {
	ctx := t.Context()
	db := quotaTestDB(t)
	limited := &Firestore{Client: db, RequestsPerSecond: 30}
	previous := &Firestore{Client: db, RequestsPerSecond: 10}
	start := time.Now().UTC().Truncate(time.Second)
	check := func(ok bool, err error, want bool) {
		t.Helper()
		if err != nil || ok != want {
			t.Fatalf("admitted=%v, want=%v, error=%v", ok, want, err)
		}
	}
	for i := range 61 {
		ok, err := limited.Allow(ctx, "100", start)
		check(ok, err, i < 60)
	}
	ok, err := limited.Allow(ctx, "200", start)
	check(ok, err, true)
	ok, err = limited.Allow(ctx, "100", start.Add(33333*time.Microsecond))
	check(ok, err, false)
	slot, ok, err := limited.reserveRate(ctx, "100", start, 1, ordinaryWait, nil)
	check(ok, err, true)
	if !slot.Equal(start.Add(33334 * time.Microsecond)) {
		t.Fatalf("unexpected first reservation: %v", slot.Sub(start))
	}
	ok, err = previous.Allow(ctx, "100", slot)
	check(ok, err, false)
	ok, err = limited.Allow(ctx, "100", slot.Add(time.Second))
	check(ok, err, true)
	for i := range 30 {
		ok, err = limited.Allow(ctx, "100", slot.Add(time.Second))
		check(ok, err, i < 29)
	}
	// Leave one unit in a full bucket. Rejecting a batch must preserve
	// that unit and every future refill for the next transaction.
	at := slot.Add(3 * time.Second)
	reserve := func(units int, limit time.Duration, want bool, delay time.Duration) {
		t.Helper()
		when, ok, err := limited.reserveRate(ctx, "100", at, units, limit, nil)
		check(ok, err, want)
		if ok && when.Sub(at) != delay {
			t.Fatalf("%d units delayed %v, want %v", units, when.Sub(at), delay)
		}
	}
	for _, units := range []int{16, 16, 16, 11} {
		reserve(units, 0, true, 0)
	}
	reserve(16, 0, false, 0)
	reserve(16, ordinaryWait, true, 500*time.Millisecond)
	reserve(16, ordinaryWait, false, 0)
	reserve(15, ordinaryWait, true, time.Second)
	ok, err = previous.Allow(ctx, "100", at.Add(time.Second))
	check(ok, err, false)
	// A skip notice still has its independent 10/s bucket.
	for i := range 61 {
		ok, err = limited.AllowUse(ctx, "100", start)
		check(ok, err, i < 60)
	}
	ok, err = limited.AllowUse(ctx, "100", start.Add(99*time.Millisecond))
	check(ok, err, false)
	ok, err = limited.AllowUse(ctx, "100", start.Add(100*time.Millisecond))
	check(ok, err, true)
}

func TestFirestoreContradictionOrdering(t *testing.T) {
	fire := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if fire == "" {
		t.Skip("Firestore emulator is required")
	}
	loopback(t, fire, false)
	ctx := context.Background()
	db, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-veto-test-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &Firestore{Client: db}
	now := time.Now().UTC().Truncate(time.Second)
	publisher := Origin{RunID: "11", RunAttempt: 1}
	failure := Origin{RunID: "22", RunAttempt: 1}
	hash := strings.Repeat("a", 64)
	env := Envelope{
		Key: "command", Signature: "s-" + strings.Repeat("1", 64), ProofHash: hash,
		Pathset: Pathset{ID: "ps-" + hash, BlobHash: hash}, Content: "c-" + hash,
	}
	probe := []Probe{{Pathset: env.Pathset.ID, Content: env.Content}}

	if err := store.Contradict(ctx, "100", env.Key, env.Signature, failure, now); err != nil {
		t.Fatal(err)
	}
	page, err := store.Candidates(ctx, "100", env.Key, "", now)
	if err != nil || len(page.Candidates) != 0 || page.NextCursor != nil {
		t.Fatalf("reserved veto exposed as candidate: %+v %v", page, err)
	}
	found, err := store.Find(ctx, "100", env.Key, probe, now)
	if err != nil || len(found) != 0 {
		t.Fatalf("reserved veto exposed as pass: %+v %v", found, err)
	}
	if err := store.Publish(ctx, "100", env, publisher, now); err != nil {
		t.Fatal(err)
	}
	sibling := env
	sibling.Signature = "s-" + strings.Repeat("2", 64)
	if err := store.Publish(ctx, "100", sibling, publisher, now); err != nil {
		t.Fatal(err)
	}
	otherKey := env
	otherKey.Key = "other-command"
	if err := store.Publish(ctx, "100", otherKey, publisher, now); err != nil {
		t.Fatal(err)
	}
	page, err = store.Candidates(ctx, "100", env.Key, "", now)
	if err != nil || len(page.Candidates) != 2 || page.Candidates[0].ContestedBy == nil ||
		page.Candidates[0].ContestedBy.RunID != failure.RunID || page.Candidates[1].ContestedBy != nil {
		t.Fatalf("contradict then publish: %+v %v", page, err)
	}
	found, err = store.Find(ctx, "100", env.Key, probe, now)
	if err != nil || len(found) != 2 {
		t.Fatalf("find candidates: %+v %v", found, err)
	}
	contested, uncontested := 0, 0
	for _, pass := range found {
		if pass.ContestedBy != nil {
			contested++
		} else {
			uncontested++
		}
	}
	if contested != 1 || uncontested != 1 {
		t.Fatalf("find returned incorrect contest states: %+v", found)
	}
	if err := store.Contradict(ctx, "100", sibling.Key, sibling.Signature, failure, now); err != nil {
		t.Fatal(err)
	}
	page, err = store.Candidates(ctx, "100", env.Key, "", now)
	if err != nil || len(page.Candidates) != 2 || page.Candidates[1].ContestedBy == nil {
		t.Fatalf("publish then contradict: %+v %v", page, err)
	}
	page, err = store.Candidates(ctx, "100", otherKey.Key, "", now)
	if err != nil || len(page.Candidates) != 1 || page.Candidates[0].ContestedBy != nil {
		t.Fatalf("other key affected: %+v %v", page, err)
	}

	expired := env
	expired.Key = "expired-veto"
	if err := store.Contradict(ctx, "100", expired.Key, expired.Signature, failure, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(Retention + time.Second)
	if err := store.Publish(ctx, "100", expired, publisher, later); err != nil {
		t.Fatal(err)
	}
	page, err = store.Candidates(ctx, "100", expired.Key, "", later)
	if err != nil || len(page.Candidates) != 1 || page.Candidates[0].ContestedBy != nil {
		t.Fatalf("expired veto affected new pass: %+v %v", page, err)
	}

	// Veto-only documents sort before the live pass. The client must be able
	// to page past them without any becoming visible as proof.
	paged := env
	paged.Key = "pagination"
	paged.Signature = "s-" + strings.Repeat("f", 64)
	for i := range 32 {
		if err := store.Contradict(ctx, "100", paged.Key, fmt.Sprintf("s-%064x", i), failure, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Publish(ctx, "100", paged, publisher, now); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now, later} {
		if at == later {
			if err := store.Publish(ctx, "100", paged, publisher, later); err != nil {
				t.Fatal(err)
			}
		}
		cursor := ""
		for _, last := range []int{15, 31} {
			page, err = store.Candidates(ctx, "100", paged.Key, cursor, at)
			if err != nil || len(page.Candidates) != 0 || page.NextCursor == nil || *page.NextCursor != fmt.Sprintf("s-%064x", last) {
				t.Fatalf("filtered page through %d: %+v %v", last, page, err)
			}
			cursor = *page.NextCursor
		}
		page, err = store.Candidates(ctx, "100", paged.Key, cursor, at)
		if err != nil || len(page.Candidates) != 1 || page.Candidates[0].Signature != paged.Signature || page.NextCursor != nil {
			t.Fatalf("live pass after filtered pages: %+v %v", page, err)
		}
	}

	race := env
	race.Key = "concurrent"
	result := make(chan error, 2)
	go func() { result <- store.Publish(ctx, "100", race, publisher, now) }()
	go func() { result <- store.Contradict(ctx, "100", race.Key, race.Signature, failure, now) }()
	for range 2 {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
	page, err = store.Candidates(ctx, "100", race.Key, "", now)
	if err != nil || len(page.Candidates) != 1 || page.Candidates[0].ContestedBy == nil {
		t.Fatalf("concurrent publish and contradict: %+v %v", page, err)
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
	storageClient, err := storage.NewClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer storageClient.Close()
	bucket := fmt.Sprintf("stoop-test-%d", time.Now().UnixNano())
	if err := storageClient.Bucket(bucket).Create(ctx, project, nil); err != nil {
		t.Fatal(err)
	}
	// fake-gcs-server's signed XML upload ignores generation preconditions.
	// This adapter preserves the signed URL target and maps that header onto
	// its supported SDK multipart precondition. It does not validate signatures.
	signedProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := "/" + bucket + "/"
		if r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, prefix) || r.Header.Get("x-goog-if-generation-match") != "0" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, prefix)
		writer := storageClient.Bucket(bucket).Object(name).If(storage.Conditions{DoesNotExist: true}).NewWriter(r.Context())
		writer.ContentEncoding = r.Header.Get("Content-Encoding")
		_, copyErr := io.Copy(writer, r.Body)
		closeErr := writer.Close()
		if copyErr != nil {
			http.Error(w, copyErr.Error(), http.StatusInternalServerError)
			return
		}
		if closeErr != nil {
			var apiErr *googleapi.Error
			if errors.As(closeErr, &apiErr) && apiErr.Code == http.StatusPreconditionFailed {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			http.Error(w, closeErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer signedProxy.Close()
	now := time.Now().UTC().Truncate(time.Second)
	blobs := &GCS{Client: storageClient, Bucket: bucket, ServiceAccount: "test@example.invalid", Sign: func(_ context.Context, _ []byte) ([]byte, error) {
		b := make([]byte, 64)
		_, err := rand.Read(b)
		return b, err
	}}
	oneGiB := new(int64(1 << 30))
	h := &Handler{Enabled: true, Verifier: testVerifier{&now}, Index: &Firestore{Client: db, RequestsPerSecond: 10}, Blobs: blobs, Allowlist: map[string]*int64{"100": oneGiB, "200": nil}, Now: func() time.Time { return now }}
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
	putSigned := func(signed SignedURL, content []byte, encoding ...string) int {
		t.Helper()
		u, err := url.Parse(*signed.URL)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := url.Parse(signedProxy.URL)
		if err != nil {
			t.Fatal(err)
		}
		u.Scheme, u.Host = proxy.Scheme, proxy.Host
		req, err := http.NewRequest(http.MethodPut, u.String(), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range signed.Headers {
			if name != "Content-Length" {
				req.Header.Set(name, value)
			}
		}
		if len(encoding) != 0 {
			req.Header.Set("Content-Encoding", encoding[0])
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	upload := func(repo, run, hash string, content []byte) SignedURL {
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
			return signed
		}
		if signed.URL == nil || signed.Headers["Content-Length"] != fmt.Sprint(len(content)) || signed.Headers["x-goog-if-generation-match"] != "0" {
			t.Fatalf("unsafe signed PUT: %+v", signed)
		}
		u, err := url.Parse(*signed.URL)
		if err != nil || !strings.Contains(u.Path, "/staging/"+repo+"/"+hash+"/") {
			t.Fatalf("wrong PUT scope: %v %v", u, err)
		}
		if code := putSigned(signed, content); code != http.StatusOK {
			t.Fatalf("signed PUT to emulator: %d", code)
		}
		return signed
	}
	finish := func(repo, run, hash string) {
		t.Helper()
		if w := call(repo, run, "POST", "/v1/blobs:finalize", map[string]any{"hash": hash}); w.Code != 204 {
			reservation, reserveErr := h.Index.Reservation(ctx, repo, hash, now)
			finalizeErr := blobs.Finalize(ctx, repo, hash, reservation)
			t.Fatalf("finalize: %d reservation=%+v %v storage=%v", w.Code, reservation, reserveErr, finalizeErr)
		}
	}
	makeEnv := func(key, seed, repo, run string) Envelope {
		t.Helper()
		paths := []byte(fmt.Sprintf(`[{"path":"src/%s.go","listed":false}]`, key))
		pathHash := fmt.Sprintf("%x", blake3.Sum256(paths))
		upload(repo, run, pathHash, paths)
		finish(repo, run, pathHash)
		proof := []byte(fmt.Sprintf(`{"v":9,"proof":{"created":%d,"seed":%q}}`, now.Unix(), seed))
		hash := fmt.Sprintf("%x", blake3.Sum256(proof))
		upload(repo, run, hash, proof)
		finish(repo, run, hash)
		duration := uint64(123)
		return Envelope{Key: key, Signature: "s-" + strings.Repeat("a", 64), Pathset: Pathset{ID: "ps-" + pathHash, BlobHash: pathHash}, Content: "c-" + strings.Repeat("c", 64), ProofHash: hash, Created: uint64(now.Unix()), DurationMS: &duration}
	}
	put := func(repo, run string, env Envelope) {
		t.Helper()
		if w := call(repo, run, "PUT", "/v1/passes", env); w.Code != 204 {
			proof, readErr := blobs.Read(ctx, repo, env.ProofHash, 8<<20)
			storeErr := h.Index.Publish(ctx, repo, env, Origin{RepositoryID: repo, RunID: run, RunAttempt: 1}, now)
			t.Fatalf("publish: %d proof=%s read=%v store=%v", w.Code, proof, readErr, storeErr)
		}
	}
	h.Allowlist["110"] = nil
	checkIdleObjects(t, db, blobs, now, makeEnv("idle-objects", "idle", "110", "11"))
	// Exercise identical keys, pathsets and signatures through both real
	// emulator stores. A provider mix-up would return another job's proof.
	org := "12345678-1234-1234-1234-123456789abc"
	projectID := "abcdef01-1234-1234-1234-123456789abc"
	providers := []ciauth.Identity{
		{Provider: ciauth.GitHub, Tenant: "42", RunID: "101"},
		{Provider: ciauth.GitLab, Tenant: "gitlab:gitlab.example:42", RunID: "102"},
		{Provider: ciauth.CircleCI, Tenant: "circleci:" + org + ":" + projectID, RunID: "a11ce000-1234-4567-89ab-0123456789ab"},
		{Provider: ciauth.Buildkite, Tenant: "buildkite:" + org + ":" + projectID, RunID: "103"},
	}
	original := h.Verifier
	identities := tenantVerifier{}
	h.Verifier = identities
	proofs := make(map[string]Envelope)
	for _, id := range providers {
		id.RunAttempt, id.ExpiresAt, id.Trusted = 1, now.Add(time.Hour).Unix(), true
		identities[id.Tenant+":"+id.RunID] = id
		h.Allowlist[id.Tenant] = nil
		env := makeEnv("shared-key", string(id.Provider), id.Tenant, id.RunID)
		put(id.Tenant, id.RunID, env)
		proofs[id.Tenant] = env
	}
	for i, id := range providers {
		env := proofs[id.Tenant]
		query := map[string]any{"key": env.Key, "probes": []Probe{{Pathset: env.Pathset.ID, Content: env.Content}}}
		res := call(id.Tenant, id.RunID, "POST", "/v1/passes:find", query)
		var result struct {
			Passes []Pass `json:"passes"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &result) != nil || len(result.Passes) != 1 ||
			result.Passes[0].ProofHash != env.ProofHash || result.Passes[0].Origin.RunID != id.RunID {
			t.Fatalf("%s: wrong proof for shared key: %d %+v", id.Provider, res.Code, result)
		}
		other := proofs[providers[(i+1)%len(providers)].Tenant]
		if w := call(id.Tenant, id.RunID, "POST", "/v1/blobs:get", map[string]any{"hash": other.ProofHash}); w.Code != http.StatusNotFound {
			t.Fatalf("%s: other provider's proof returned %d", id.Provider, w.Code)
		}
	}
	h.Verifier = original

	a := makeEnv("a-command", "A", "100", "11")
	put("100", "11", a)
	// A pre-upgrade row has no verification marker. A later verified log can
	// replace that row's proof once without extending its retention or veto.
	// Each case has its own rate budget, since the fixture clock is fixed.
	for _, repo := range []string{"501", "502"} {
		contested := repo == "502"
		h.Allowlist[repo] = nil
		key := "legacy-repair"
		legacy := makeEnv(key, "legacy", repo, "11")
		put(repo, "11", legacy)
		legacyRef := db.Collection("repos").Doc(repo).Collection("keys").Doc(key).Collection("passes").Doc(legacy.Signature)
		witnesses := []Reuse{{Origin: Origin{RunID: "22", RunAttempt: 1, JobID: "23"}, ProofHash: legacy.ProofHash}}
		producers := []Producer{{Origin: Origin{RunID: "12", RunAttempt: 1}, ProofHash: legacy.ProofHash}}
		if _, err := legacyRef.Update(ctx, []firestore.Update{
			{Path: "log_verified", Value: firestore.Delete},
			{Path: "reuses", Value: witnesses},
			{Path: "producers", Value: producers},
		}); err != nil {
			t.Fatal(err)
		}
		before, err := legacyRef.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var prior storedPass
		if err := before.DataTo(&prior); err != nil {
			t.Fatal(err)
		}
		if contested {
			if w := call(repo, "33", "POST", "/v1/contradictions", map[string]any{"key": key, "signature": legacy.Signature}); w.Code != http.StatusNoContent {
				t.Fatalf("legacy contradiction: %d", w.Code)
			}
		}
		logBytes := []byte("verified log bytes")
		logHash := fmt.Sprintf("%x", blake3.Sum256(logBytes))
		upload(repo, "44", logHash, logBytes)
		finish(repo, "44", logHash)
		newProof := []byte(fmt.Sprintf(`{"v":9,"proof":{"created":%d,"log":{"v":1,"object":%q,"size":%d,"bytes":4}}}`, now.Unix(), logHash, len(logBytes)))
		newHash := fmt.Sprintf("%x", blake3.Sum256(newProof))
		upload(repo, "44", newHash, newProof)
		finish(repo, "44", newHash)
		replacement := legacy
		replacement.ProofHash = newHash
		replacement.RepairLogless = true
		put(repo, "44", replacement)
		after, err := legacyRef.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var got storedPass
		if err := after.DataTo(&got); err != nil {
			t.Fatal(err)
		}
		if !got.ExpireAt.Equal(prior.ExpireAt) {
			t.Fatal("legacy repair extended retention")
		}
		if len(got.Producers) != 1 || got.Producers[0] != producers[0] {
			t.Fatalf("legacy producer changed: %+v", got.Producers)
		}
		if contested {
			if got.Pass.ProofHash != legacy.ProofHash || got.Pass.ContestedBy == nil || got.LogVerified != nil || len(got.Reuses) != 1 {
				t.Fatalf("legacy veto was overwritten: %+v", got)
			}
		} else {
			if got.Pass.ProofHash != newHash || got.Pass.Origin.RunID != "44" || got.Pass.ContestedBy != nil || got.LogVerified == nil || !*got.LogVerified || len(got.Reuses) != 0 {
				t.Fatalf("legacy proof not repaired: %+v", got)
			}
			if _, err := candidateFromStored(legacy.Signature, got); err != nil {
				t.Fatalf("repaired candidate rejected: %v", err)
			}
		}
	}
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
	largePaths := make([]struct {
		Path   string `json:"path"`
		Listed bool   `json:"listed"`
	}, 50000)
	for i := range largePaths {
		largePaths[i].Path = fmt.Sprintf("src/file-%05d.go", i)
	}
	largeBytes, err := json.Marshal(largePaths)
	if err != nil || len(largeBytes) <= 1<<20 {
		t.Fatalf("large fixture: %d %v", len(largeBytes), err)
	}
	largeHash := fmt.Sprintf("%x", blake3.Sum256(largeBytes))
	upload("100", "11", largeHash, largeBytes)
	finish("100", "11", largeHash)
	large := a
	large.Key = "large-pathset"
	large.Pathset = Pathset{ID: "ps-" + largeHash, BlobHash: largeHash}
	put("100", "11", large)
	largeRead, err := blobs.Read(ctx, "100", largeHash, MaxBlobSize)
	if err != nil || !bytes.Equal(largeRead, largeBytes) {
		t.Fatalf("large pathset was truncated: %v", err)
	}
	pageCollection := db.Collection("repos").Doc("100").Collection("keys").Doc("paged").Collection("pathsets")
	for i := range 35 {
		hash := fmt.Sprintf("%064x", i)
		ref := Pathset{ID: "ps-" + hash, BlobHash: hash}
		if _, err := pageCollection.Doc(ref.ID).Set(ctx, storedPathset{Pathset: ref, ExpireAt: now.Add(Retention)}); err != nil {
			t.Fatal(err)
		}
	}
	cursor, count := "", 0
	for {
		pageResponse := call("100", "11", "POST", "/v1/pathsets", map[string]any{"key": "paged", "cursor": cursor})
		var page PathsetPage
		if pageResponse.Code != 200 || json.Unmarshal(pageResponse.Body.Bytes(), &page) != nil || len(page.Pathsets) > 16 {
			t.Fatalf("pathset page: %d %s", pageResponse.Code, pageResponse.Body.String())
		}
		count += len(page.Pathsets)
		if page.NextCursor == nil {
			break
		}
		if *page.NextCursor <= cursor {
			t.Fatalf("invalid cursor: %q", *page.NextCursor)
		}
		cursor = *page.NextCursor
	}
	if count != 35 {
		t.Fatalf("pathset pagination returned %d of 35", count)
	}
	if w := call("200", "22", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 404 {
		t.Fatalf("B reading A pathsets: %d", w.Code)
	}
	if w := call("200", "22", "POST", "/v1/blobs:get", map[string]any{"hash": a.ProofHash}); w.Code != 404 {
		t.Fatalf("B reading A blob: %d", w.Code)
	}
	if w := call("200", "22", "POST", "/v1/blobs:get", map[string]any{"hash": a.Pathset.BlobHash}); w.Code != 404 {
		t.Fatalf("B reading A path list: %d", w.Code)
	}
	b := makeEnv("b-command", "B", "200", "22")
	put("200", "22", b)
	if w := call("100", "11", "POST", "/v1/pathsets", map[string]any{"key": b.Key}); w.Code != 404 {
		t.Fatalf("A reading B pathsets: %d", w.Code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:get", map[string]any{"hash": b.ProofHash}); w.Code != 404 {
		t.Fatalf("A reading B blob: %d", w.Code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:get", map[string]any{"hash": b.Pathset.BlobHash}); w.Code != 404 {
		t.Fatalf("A reading B path list: %d", w.Code)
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
	raceBlob := []byte("concurrent finalize")
	raceHash := fmt.Sprintf("%x", blake3.Sum256(raceBlob))
	upload("100", "11", raceHash, raceBlob)
	finalized := make(chan int, 2)
	go func() {
		finalized <- call("100", "11", "POST", "/v1/blobs:finalize", map[string]any{"hash": raceHash}).Code
	}()
	go func() {
		finalized <- call("100", "11", "POST", "/v1/blobs:finalize", map[string]any{"hash": raceHash}).Code
	}()
	if first, second := <-finalized, <-finalized; first != 204 || second != 204 {
		t.Fatalf("concurrent finalize: %d %d", first, second)
	}
	badHash := fmt.Sprintf("%x", blake3.Sum256([]byte("good")))
	badURL := upload("100", "11", badHash, []byte("evil"))
	quotaRef := db.Collection("repos").Doc("100").Collection("quota").Doc("uploads")
	before, err := quotaRef.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if w := call("100", "11", "POST", "/v1/blobs:finalize", map[string]any{"hash": badHash}); w.Code != 422 {
		t.Fatalf("wrong blob hash: %d", w.Code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:get", map[string]any{"hash": badHash}); w.Code != 404 {
		t.Fatalf("mismatched blob was promoted: %d", w.Code)
	}
	if code := putSigned(badURL, []byte("evil")); code != http.StatusPreconditionFailed {
		t.Fatalf("replayed signed PUT: %d", code)
	}
	after, err := quotaRef.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(before.Data()) != fmt.Sprint(after.Data()) {
		t.Fatal("replayed PUT changed quota")
	}
	encodedBytes := []byte("matching raw object bytes")
	encodedHash := fmt.Sprintf("%x", blake3.Sum256(encodedBytes))
	encodedResponse := call("100", "11", "POST", "/v1/blobs:missing", map[string]any{"hash": encodedHash, "size": len(encodedBytes)})
	var encodedURL SignedURL
	if encodedResponse.Code != 200 || json.Unmarshal(encodedResponse.Body.Bytes(), &encodedURL) != nil || encodedURL.URL == nil {
		t.Fatal("encoded upload URL unavailable")
	}
	if code := putSigned(encodedURL, encodedBytes, "gzip"); code != 200 {
		t.Fatalf("encoded PUT: %d", code)
	}
	if w := call("100", "11", "POST", "/v1/blobs:finalize", map[string]any{"hash": encodedHash}); w.Code != 422 {
		t.Fatalf("encoded object accepted: %d", w.Code)
	}
	if w := call("300", "1", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 404 {
		t.Fatalf("not allowlisted: %d", w.Code)
	}
	if w := call("100", "expired", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 401 {
		t.Fatalf("expired token: %d", w.Code)
	}
	beforeVerify, savedVerifier := now, h.Verifier
	h.Verifier = verifierFunc(func(context.Context, string) (ciauth.Identity, error) {
		exp := now.Add(time.Second).Unix()
		now = now.Add(2 * time.Second)
		return ciauth.Identity{Trusted: true, Tenant: "100", RunID: "11", RunAttempt: 1, ExpiresAt: exp}, nil
	})
	if w := call("100", "11", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 401 {
		t.Fatalf("token expired during verification: %d", w.Code)
	}
	now, h.Verifier = beforeVerify, savedVerifier
	h.Enabled = false
	if w := call("100", "11", "POST", "/v1/pathsets", map[string]any{"key": a.Key}); w.Code != 410 {
		t.Fatalf("disabled: %d", w.Code)
	}
	h.Enabled = true
	futureNow := now.Add(Retention + time.Second)
	expiredPasses, err := h.Index.Find(ctx, "100", a.Key, []Probe{{Pathset: a.Pathset.ID, Content: a.Content}}, futureNow)
	if err != nil || len(expiredPasses) != 0 {
		t.Fatalf("expired contested pass: %v %v", expiredPasses, err)
	}
	fresh := a
	fresh.Created = uint64(futureNow.Unix())
	if err := h.Index.Publish(ctx, "100", fresh, Origin{RunID: "44", RunAttempt: 1}, futureNow); err != nil {
		t.Fatal(err)
	}
	freshPasses, err := h.Index.Find(ctx, "100", a.Key, []Probe{{Pathset: a.Pathset.ID, Content: a.Content}}, futureNow)
	if err != nil || len(freshPasses) != 1 || freshPasses[0].ContestedBy != nil {
		t.Fatalf("new pass remained contested: %v %v", freshPasses, err)
	}
	for i := range 16 {
		hash := fmt.Sprintf("%064x", i)
		if _, err := h.Index.Reserve(ctx, "999", hash, MaxBlobSize, oneGiB, now); err != nil {
			t.Fatalf("reservation %d: %v", i, err)
		}
	}
	h.Allowlist["999"] = oneGiB
	if w := call("999", "11", "POST", "/v1/blobs:missing", map[string]any{"hash": idleHash(16), "size": 1}); w.Code != 429 || w.Body.Len() != 0 {
		t.Fatalf("quota did not refuse excess bytes: %d %s", w.Code, w.Body)
	}
	later := now.Add(10 * 24 * time.Hour)
	if _, err := h.Index.Reserve(ctx, "999", fmt.Sprintf("%064x", 16), 1, oneGiB, later); err != nil {
		t.Fatalf("quota window did not advance: %v", err)
	}
	h.Allowlist["333"] = new(int64(64 << 10))
	h.Allowlist["444"] = new(int64(128 << 10))
	quotaBody := map[string]any{"hash": strings.Repeat("d", 64), "size": 65537}
	if w := call("333", "11", "POST", "/v1/blobs:missing", quotaBody); w.Code != 429 || w.Body.Len() != 0 {
		t.Fatalf("low quota response: %d %s", w.Code, w.Body.String())
	}
	if w := call("444", "11", "POST", "/v1/blobs:missing", quotaBody); w.Code != 200 {
		t.Fatalf("higher repository quota: %d %s", w.Code, w.Body.String())
	}
	h.Allowlist["444"] = new(int64(64 << 10))
	another := map[string]any{"hash": strings.Repeat("e", 64), "size": 1}
	if w := call("444", "11", "POST", "/v1/blobs:missing", another); w.Code != 429 {
		t.Fatalf("lowered quota must refuse instead of treating history as corrupt: %d", w.Code)
	}
	otherProcess := &Firestore{Client: db, RequestsPerSecond: 10}
	for i := range 60 {
		index := h.Index
		if i%2 == 1 {
			index = otherProcess
		}
		allowed, err := index.Allow(ctx, "777", now)
		if err != nil || !allowed {
			t.Fatalf("shared rate token %d: %v %v", i, allowed, err)
		}
	}
	if allowed, err := otherProcess.Allow(ctx, "777", now); err != nil || allowed {
		t.Fatalf("shared rate budget reset across handlers: %v %v", allowed, err)
	}
	// Both handlers must see the same future refills. A client that makes
	// an immediate decision (including an old revision) cannot spend one.
	for i := 1; i <= 10; i++ {
		index := otherProcess
		if i%2 == 1 {
			index = h.Index.(*Firestore)
		}
		start, ok, err := index.reserveRate(ctx, "777", now, 1, ordinaryWait, nil)
		if err != nil || !ok || start.Sub(now) != time.Duration(i)*100*time.Millisecond {
			t.Fatalf("slot %d: %v %v %v", i, start.Sub(now), ok, err)
		}
	}
	if ok, err := otherProcess.Allow(ctx, "777", now.Add(900*time.Millisecond)); err != nil || ok {
		t.Fatalf("immediate admission jumped a reservation: %v %v", ok, err)
	}
	// A full ordinary queue still admits a notice. Bad requests and
	// missing proofs consume only the tenant's separate, shared use budget.
	h.Allowlist["777"], h.Allowlist["778"] = nil, nil
	use := Usage{Key: "rate", Signature: "s-" + idleHash(1), ProofHash: idleHash(2)}
	findRate := map[string]string{"key": use.Key}
	idleRequest(t, h, "777", "POST", "/v1/passes:find", findRate, 429)
	idleRequest(t, h, "777", "POST", "/v1/passes:use", use, 404)
	for range 59 {
		idleRequest(t, h, "778", "POST", "/v1/passes:use", nil, 400)
	}
	idleRequest(t, h, "778", "POST", "/v1/passes:use", use, 404)
	h.Index = otherProcess
	idleRequest(t, h, "778", "POST", "/v1/passes:use", use, 429)
	idleRequest(t, h, "777", "POST", "/v1/passes:use", use, 404)
	idleRequest(t, h, "778", "POST", "/v1/passes:find", findRate, 200)
	idleRequest(t, h, "778", "POST", "/v1/contradictions", map[string]string{"key": use.Key, "signature": use.Signature}, 204)
	if allowed, err := h.Index.AllowUse(ctx, "778", now.Add(100*time.Millisecond)); err != nil || !allowed {
		t.Fatalf("use budget did not refill: %v %v", allowed, err)
	}
	start, ok, err := otherProcess.reserveRate(ctx, "777", now, 1, vetoWait, nil)
	if err != nil || !ok || start.Sub(now) != 1100*time.Millisecond {
		t.Fatalf("veto behind a full ordinary queue: %v %v %v", start.Sub(now), ok, err)
	}
	if allowed, err := h.Index.Allow(ctx, "777", start.Add(100*time.Millisecond)); err != nil || !allowed {
		t.Fatalf("shared rate did not refill after the last reservation: %v %v", allowed, err)
	}
	if allowed, err := h.Index.Allow(ctx, "778", now); err != nil || !allowed {
		t.Fatalf("other repository was rate limited: %v %v", allowed, err)
	}
	t.Run("queued requests", func(t *testing.T) { checkQueuedRequests(t, db, now) })
}
