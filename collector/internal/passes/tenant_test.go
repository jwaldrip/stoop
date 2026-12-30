package passes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/zeebo/blake3"
)

type tenantVerifier map[string]ciauth.Identity

func (v tenantVerifier) Verify(_ context.Context, s string) (ciauth.Identity, error) {
	id, ok := v[s]
	if !ok {
		return id, oidc.ErrInvalid
	}
	return id, nil
}

type tenantIndex struct {
	Index
	allowed, read string
}

func (i *tenantIndex) Allow(_ context.Context, tenant string, _ time.Time) (bool, error) {
	i.allowed = tenant
	return true, nil
}

func (i *tenantIndex) Pathsets(_ context.Context, tenant, key, cursor string, _ time.Time) (PathsetPage, error) {
	i.read = tenant
	return PathsetPage{Pathsets: []Pathset{{ID: tenant, BlobHash: key}}}, nil
}

type tenantBlobs struct{ Blobs }

type sealedIndex struct {
	Index
	published      int
	last           Envelope
	reservedTenant string
	reservedSize   int64
	quota          *int64
}

func (i *sealedIndex) Allow(context.Context, string, time.Time) (bool, error)    { return true, nil }
func (i *sealedIndex) AllowUse(context.Context, string, time.Time) (bool, error) { return true, nil }
func (i *sealedIndex) Publish(_ context.Context, _ string, env Envelope, _ Origin, _ time.Time) error {
	i.published++
	i.last = env
	return nil
}

func (i *sealedIndex) Reserve(_ context.Context, tenant, _ string, size int64, quota *int64, _ time.Time) (UploadReservation, error) {
	i.reservedTenant, i.reservedSize, i.quota = tenant, size, quota
	return UploadReservation{Size: size}, nil
}

func (i *sealedIndex) Reservation(context.Context, string, string, time.Time) (UploadReservation, error) {
	return UploadReservation{Size: 40}, nil
}

type sealedBlobs struct {
	Blobs
	objects map[string]map[string][]byte
	reads   int
	digest  string
}

func (b *sealedBlobs) Retain(_ context.Context, repo, hash string, _ time.Time) (bool, error) {
	_, ok := b.objects[repo][hash]
	return ok, nil
}

func (b *sealedBlobs) Missing(context.Context, string, string, UploadReservation) (SignedURL, error) {
	u := "https://upload.invalid"
	return SignedURL{URL: &u}, nil
}

func (b *sealedBlobs) Read(context.Context, string, string, int64) ([]byte, error) {
	b.reads++
	return nil, ErrInvalid
}

func (b *sealedBlobs) FinalizeSealed(_ context.Context, _, _, digest string, _ UploadReservation) error {
	b.digest = digest
	return nil
}

func TestSealedWireIsolation(t *testing.T) {
	now := time.Now().UTC()
	hexA, hexB, hexC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	key := "sk1-" + hexA
	index := &sealedIndex{}
	blobs := &sealedBlobs{objects: map[string]map[string][]byte{
		"42": {hexB: []byte("ciphertext"), hexC: []byte("ciphertext")},
	}}
	verifier := tenantVerifier{
		"42": {Trusted: true, Tenant: "42", RunID: "1", RunAttempt: 1, ExpiresAt: now.Add(time.Hour).Unix()},
		"43": {Trusted: true, Tenant: "43", RunID: "2", RunAttempt: 1, ExpiresAt: now.Add(time.Hour).Unix()},
	}
	h := &Handler{Enabled: true, Sealed: true, Verifier: verifier, Index: index, Blobs: blobs, Allowlist: map[string]*int64{"42": new(int64(500)), "43": nil}, Now: func() time.Time { return now }}
	call := func(tenant, method, path string, body map[string]any) int {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(data))
		r.Header.Set("Authorization", "Bearer "+tenant)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	env := map[string]any{
		"key": key, "signature": "s-" + hexA, "pathset": map[string]string{"id": "ps-" + hexA, "blob_hash": hexA},
		"content": "c-" + hexA, "proof_hash": hexA, "created": now.Unix(),
		"sealed_proof": hexB, "sealed_pathset": hexC,
	}
	if got := call("42", http.MethodPut, "/v1/passes", env); got != 204 || index.published != 1 || blobs.reads != 0 {
		t.Fatalf("sealed publish status=%d writes=%d plaintext reads=%d", got, index.published, blobs.reads)
	}
	if got := call("43", http.MethodPut, "/v1/passes", env); got != 404 || index.published != 1 {
		t.Fatalf("cross-tenant publish status=%d writes=%d", got, index.published)
	}
	env["repair_logless"] = false
	if got := call("42", http.MethodPut, "/v1/passes", env); got != 400 {
		t.Fatalf("sealed repair accepted: %d", got)
	}
	delete(env, "repair_logless")
	delete(env, "sealed_proof")
	if got := call("42", http.MethodPut, "/v1/passes", env); got != 400 {
		t.Fatalf("legacy publish accepted: %d", got)
	}
	for _, tc := range []struct {
		endpoint string
		body     map[string]any
	}{
		{"/v1/pathsets", map[string]any{"key": "legacy"}},
		{"/v1/passes:candidates", map[string]any{"key": "legacy"}},
		{"/v1/passes:find", map[string]any{"key": "legacy", "probes": []any{}}},
		{"/v1/passes:use", map[string]any{"key": "legacy", "signature": "s-" + hexA, "proof_hash": hexA}},
		{"/v1/contradictions", map[string]any{"key": "legacy", "signature": "s-" + hexA}},
	} {
		if got := call("42", http.MethodPost, tc.endpoint, tc.body); got != 400 {
			t.Errorf("legacy key accepted at %s: %d", tc.endpoint, got)
		}
	}
	if got := call("42", http.MethodPost, "/v1/blobs:missing", map[string]any{"hash": hexA, "size": 40}); got != 400 {
		t.Fatalf("legacy upload accepted: %d", got)
	}
	if got := call("42", http.MethodPost, "/v1/blobs:missing", map[string]any{"hash": hexA, "size": 39, "sealed": true}); got != 400 {
		t.Fatalf("short ciphertext accepted: %d", got)
	}
	if got := call("42", http.MethodPost, "/v1/blobs:missing", map[string]any{"hash": hexA, "size": 40, "sealed": true}); got != 200 || index.reservedTenant != "42" || index.reservedSize != 40 || index.quota == nil || *index.quota != 500 {
		t.Fatalf("sealed reservation status=%d tenant=%s size=%d quota=%v", got, index.reservedTenant, index.reservedSize, index.quota)
	}
	if got := call("43", http.MethodPost, "/v1/blobs:missing", map[string]any{"hash": hexA, "size": 40, "sealed": true}); got != 200 || index.reservedTenant != "43" || index.quota != nil {
		t.Fatalf("uncapped reservation status=%d tenant=%s quota=%v", got, index.reservedTenant, index.quota)
	}
	if got := call("42", http.MethodPost, "/v1/blobs:finalize", map[string]any{"hash": hexA, "sealed": true}); got != 400 {
		t.Fatalf("missing digest accepted: %d", got)
	}
	if got := call("42", http.MethodPost, "/v1/blobs:finalize", map[string]any{"hash": hexA, "sealed": true, "digest": hexB}); got != 204 || blobs.digest != hexB {
		t.Fatalf("sealed finalize status=%d digest=%s", got, blobs.digest)
	}
	h.Sealed = false
	if got := call("42", http.MethodPost, "/v1/blobs:missing", map[string]any{"hash": hexA, "size": 40, "sealed": false}); got != 400 {
		t.Fatalf("sealed marker accepted in plain mode: %d", got)
	}
	env["sealed_proof"] = hexB
	if got := call("42", http.MethodPut, "/v1/passes", env); got != 400 {
		t.Fatalf("sealed fields accepted in plain mode: %d", got)
	}
}

func TestReservationRejectsInvalidSizeOrExplicitLimit(t *testing.T) {
	store := &Firestore{}
	for _, tc := range []struct {
		size  int64
		limit *int64
	}{
		{-1, nil}, {MaxBlobSize + 1, nil}, {1, new(int64(0))}, {1, new(int64(-1))},
	} {
		if _, err := store.Reserve(t.Context(), "42", idleHash(1), tc.size, tc.limit, time.Now()); err != ErrInvalid {
			t.Fatalf("size=%d limit=%v: %v", tc.size, tc.limit, err)
		}
	}
}

func TestSealedUploadIntegrity(t *testing.T) {
	ciphertext := append([]byte("stoopsealed\x01"), bytes.Repeat([]byte{7}, 28)...)
	sum := blake3.Sum256(ciphertext)
	digest := fmt.Sprintf("%x", sum)
	plaintext := bytes.Repeat([]byte("x"), 40)
	plaintextSum := blake3.Sum256(plaintext)
	if err := verifyUpload(bytes.NewReader(ciphertext), int64(len(ciphertext)), digest, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		body   []byte
		size   int64
		digest string
	}{
		{"wrong digest", ciphertext, int64(len(ciphertext)), strings.Repeat("0", 64)},
		{"wrong length", ciphertext, int64(len(ciphertext)) + 1, digest},
		{"truncated magic", ciphertext[:5], 5, digest},
		{"plaintext", plaintext, 40, fmt.Sprintf("%x", plaintextSum)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyUpload(bytes.NewReader(tc.body), tc.size, tc.digest, true); err == nil {
				t.Fatal("invalid upload accepted")
			}
		})
	}
	plain := &GCS{}
	sealed := &GCS{Sealed: true}
	if plain.blobName("42", digest) == sealed.blobName("42", digest) || plain.stageName("42", digest, "upload") == sealed.stageName("42", digest, "upload") || sealed.blobName("42", digest) == sealed.blobName("43", digest) {
		t.Fatal("storage namespaces overlap")
	}
	// Valid tenants never contain a slash, and "sealed" is not a valid tenant.
	if plain.blobName("sealed", digest) == sealed.blobName("42", digest) || plain.stageName("sealed", digest, "upload") == sealed.stageName("42", digest, "upload") {
		t.Fatal("legacy tenant namespace overlaps sealed storage")
	}
	if sealed.blobName("42", digest) != "verified/sealed/42/"+digest || sealed.stageName("42", digest, "upload") != "staging/sealed/42/"+digest+"/upload" {
		t.Fatal("sealed storage is outside existing lifecycle prefixes")
	}
}

func TestHandlerTenantIsolation(t *testing.T) {
	now := time.Now()
	names := []string{"42", "gitlab:gitlab.example:42", "circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc", "buildkite:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc"}
	verifier := tenantVerifier{}
	allow := map[string]*int64{}
	for _, name := range names {
		verifier[name] = ciauth.Identity{Trusted: true, Tenant: name, RunID: "1", RunAttempt: 1, ExpiresAt: now.Add(time.Hour).Unix()}
		allow[name] = nil
	}
	index := &tenantIndex{}
	h := &Handler{Enabled: true, Verifier: verifier, Index: index, Blobs: tenantBlobs{}, Allowlist: allow}
	for _, tenant := range names {
		r := httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
		r.Header.Set("Authorization", "Bearer "+tenant)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var page PathsetPage
		if e := json.Unmarshal(w.Body.Bytes(), &page); e != nil || w.Code != 200 || len(page.Pathsets) != 1 || page.Pathsets[0].ID != tenant || index.allowed != tenant || index.read != tenant {
			t.Fatalf("tenant %s: code=%d page=%+v read=%s allowed=%s error=%v", tenant, w.Code, page, index.read, index.allowed, e)
		}
	}
	delete(allow, names[1])
	r := httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
	r.Header.Set("Authorization", "Bearer "+names[1])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("non-allowlisted tenant: %d", w.Code)
	}
	r = httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
	r.Header.Set("Authorization", "Bearer invalid")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token: %d", w.Code)
	}
}
