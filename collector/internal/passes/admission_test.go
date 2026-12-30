package passes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

// memoryTenants pins like the Firestore store, without it.
type memoryTenants map[string]string

func (m memoryTenants) Pin(_ context.Context, tenant, source string, _ time.Time) (bool, error) {
	if old, ok := m[tenant]; ok && old != source {
		return false, nil
	}
	m[tenant] = source
	return true, nil
}

func jobRequest(h *Handler, token, method, path, body string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

func TestReadOnlyJobCannotWrite(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Unix()
	verifier := tenantVerifier{"outside": {Tenant: "42", RunID: "1", RunAttempt: 1, ExpiresAt: expiry}}
	h := &Handler{Enabled: true, Verifier: verifier, Index: &tenantIndex{}, Blobs: tenantBlobs{}, Allowlist: map[string]*int64{"42": nil}, Tenants: memoryTenants{}}
	if code, body := jobRequest(h, "outside", "POST", "/v1/pathsets", `{"key":"sample"}`); code != http.StatusOK {
		t.Fatalf("read refused: %d %s", code, body)
	}
	for _, write := range [][2]string{
		{"PUT", "/v1/passes"},
		{"POST", "/v1/passes:use"},
		{"POST", "/v1/contradictions"},
		{"POST", "/v1/blobs:missing"},
		{"POST", "/v1/blobs:finalize"},
		{"POST", receiptPath},
	} {
		if code, body := jobRequest(h, "outside", write[0], write[1], `{}`); code != http.StatusForbidden || body != `{"refusal":"untrusted"}` {
			t.Errorf("%s %s: %d %s", write[0], write[1], code, body)
		}
	}
}

func TestSessionPinsSource(t *testing.T) {
	now := time.Now()
	job := func(provider ciauth.Provider, tenant, source string) ciauth.Identity {
		return ciauth.Identity{Provider: provider, Tenant: tenant, RunID: "1", RunAttempt: 1, Source: source, Trusted: true, ExpiresAt: now.Add(time.Hour).Unix()}
	}
	verifier := tenantVerifier{
		"github":    job(ciauth.GitHub, "42", "github.com/owner/repo"),
		"renamed":   job(ciauth.GitHub, "42", "github.com/owner/renamed"),
		"circle":    job(ciauth.CircleCI, "circleci:o:p", "github.com/owner/repo"),
		"fork":      job(ciauth.CircleCI, "circleci:o:p", "github.com/outsider/repo"),
		"nosource":  job(ciauth.CircleCI, "circleci:o:p", ""),
		"buildkite": job(ciauth.Buildkite, "buildkite:o:p", ""),
		"unlisted":  job(ciauth.GitHub, "43", "github.com/other/repo"),
	}
	tenants := memoryTenants{}
	h := &Handler{
		Enabled: true, Verifier: verifier, Index: &tenantIndex{}, Blobs: tenantBlobs{}, Tenants: tenants,
		Allowlist: map[string]*int64{"42": nil, "circleci:o:p": nil, "buildkite:o:p": nil},
	}
	const sourceRefusal = `{"refusal":"source"}`
	for _, step := range []struct {
		token, path, body, want string
		code                    int
	}{
		{"github", sessionPath, `{}`, `{"tenant":"42"}`, 200},
		{"renamed", sessionPath, `{}`, sourceRefusal, 403},
		{"github", sessionPath, `{"source":"github.com/owner/repo"}`, "", 400},
		{"unlisted", sessionPath, `{}`, `{"refusal":"tenant"}`, 404},
		// CircleCI is checked on data routes too, whether or not a session ran.
		{"nosource", "/v1/pathsets", `{"key":"sample"}`, sourceRefusal, 403},
		{"circle", "/v1/pathsets", `{"key":"sample"}`, "", 200},
		{"fork", "/v1/pathsets", `{"key":"sample"}`, sourceRefusal, 403},
		{"fork", sessionPath, `{}`, sourceRefusal, 403},
		{"circle", sessionPath, `{}`, `{"tenant":"circleci:o:p"}`, 200},
		{"buildkite", sessionPath, `{}`, sourceRefusal, 403},
		{"buildkite", sessionPath, `{"source":"git@github.com:owner/repo.git"}`, `{"tenant":"buildkite:o:p"}`, 200},
		{"buildkite", sessionPath, `{"source":"https://github.com/owner/repo"}`, `{"tenant":"buildkite:o:p"}`, 200},
		{"buildkite", sessionPath, `{"source":"github.com/outsider/repo"}`, sourceRefusal, 403},
	} {
		code, body := jobRequest(h, step.token, "POST", step.path, step.body)
		if code != step.code || (step.want != "" && body != step.want) {
			t.Errorf("%s %s %s: %d %s", step.token, step.path, step.body, code, body)
		}
	}
	if code, _ := jobRequest(h, "github", "GET", sessionPath, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET session: %d", code)
	}
	// Without the hosted settings there is no session and no source check.
	h.Tenants = nil
	if code, _ := jobRequest(h, "github", "POST", sessionPath, `{}`); code != http.StatusNotFound {
		t.Errorf("session served while off: %d", code)
	}
	if code, _ := jobRequest(h, "fork", "POST", "/v1/pathsets", `{"key":"sample"}`); code != http.StatusOK {
		t.Errorf("source checked while off: %d", code)
	}
}

func TestOpenAdmissionAndDeny(t *testing.T) {
	quota := int64(5)
	h := &Handler{Allowlist: map[string]*int64{"42": nil, "43": &quota, "44": nil}, Deny: map[string]bool{"44": true, "45": true}}
	check := func(tenant string, admitted bool, want *int64) {
		t.Helper()
		got, ok := h.terms(tenant)
		if ok != admitted || (got == nil) != (want == nil) || (want != nil && *got != *want) {
			t.Errorf("%s: admitted=%v quota=%v", tenant, ok, got)
		}
	}
	check("42", true, nil)
	check("46", false, nil)
	h.Open = true
	open := openQuota
	check("42", true, nil)
	check("43", true, &quota)
	check("44", false, nil)
	check("45", false, nil)
	check("46", true, &open)
}

func TestFirestorePinnedSource(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	now := time.Now().UTC()
	const tenant = "gitlab:gitlab.example:8443:42"
	for _, step := range []struct {
		source string
		want   bool
	}{{"host/a", true}, {"host/a", true}, {"host/b", false}, {"host/a", true}} {
		if ok, err := store.Pin(t.Context(), tenant, step.source, now); err != nil || ok != step.want {
			t.Fatalf("%s: %v %v", step.source, ok, err)
		}
	}
	// Deleting the record is the operator's reset.
	if _, err := store.Client.Collection("tenants").Doc(tenant).Delete(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.Pin(t.Context(), tenant, "host/b", now); err != nil || !ok {
		t.Fatalf("after reset: %v %v", ok, err)
	}
}

func TestFirestoreOpenAdmissionLimits(t *testing.T) {
	ctx := t.Context()
	db := quotaTestDB(t)
	listed := map[string]*int64{"42": nil}
	store := &Firestore{Client: db, Open: &OpenTerms{Listed: listed, DailyBytes: 3 * MaxBlobSize}}
	now := time.Now().UTC().Truncate(24 * time.Hour)
	allowance := 2 * MaxBlobSize
	reserve := func(tenant string, n int, limit *int64, at time.Time) error {
		_, err := store.Reserve(ctx, tenant, idleHash(n), MaxBlobSize, limit, at)
		return err
	}
	for i, step := range []struct {
		tenant string
		limit  *int64
		at     time.Time
		want   error
	}{
		{"100", &allowance, now, nil},
		{"100", &allowance, now, nil},
		{"100", &allowance, now, ErrQuota}, // Its own allowance.
		{"200", &allowance, now, nil},
		{"300", &allowance, now, ErrQuota}, // The ceiling all open tenants share.
		{"42", nil, now, nil},              // Listed tenants are outside it.
		{"300", &allowance, now.Add(24 * time.Hour), nil},
		{"100", &allowance, now.Add(24 * time.Hour), ErrQuota}, // Ten dates, not one.
		{"100", &allowance, now.Add(10 * 24 * time.Hour), nil},
	} {
		if err := reserve(step.tenant, i, step.limit, step.at); err != step.want {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	// A refusal at the ceiling charged the tenant nothing.
	if docs, err := store.repo("42").Collection("quota").Documents(ctx).GetAll(); err != nil || len(docs) != 0 {
		t.Fatalf("listed tenant charged: %d %v", len(docs), err)
	}

	// Only unlisted tenants are rated, ten per second after a burst of 60.
	for _, tc := range []struct {
		tenant  string
		refused bool
	}{{"400", true}, {"42", false}} {
		for range 60 {
			if ok, err := store.Allow(ctx, tc.tenant, now); err != nil || !ok {
				t.Fatalf("%s burst: %v %v", tc.tenant, ok, err)
			}
		}
		if ok, err := store.Allow(ctx, tc.tenant, now); err != nil || ok == tc.refused {
			t.Fatalf("%s past burst: %v %v", tc.tenant, ok, err)
		}
		if tc.refused {
			if ok, err := store.Allow(ctx, tc.tenant, now.Add(100*time.Millisecond)); err != nil || !ok {
				t.Fatalf("%s refill: %v %v", tc.tenant, ok, err)
			}
		}
	}
}
