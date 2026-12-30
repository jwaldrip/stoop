package passes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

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
	h := &Handler{Enabled: true, Verifier: verifier, Index: &tenantIndex{}, Blobs: tenantBlobs{}, Allowlist: map[string]*int64{"42": nil}}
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

// sessionFixture serves sessions from the emulator with key release on for
// GitHub and Buildkite, where only github.com/owner/repo is public.
func sessionFixture(t *testing.T) (*Handler, *Firestore) {
	t.Helper()
	store := &Firestore{Client: quotaTestDB(t)}
	now := time.Now()
	job := func(provider ciauth.Provider, tenant, source, visibility string, trusted bool) ciauth.Identity {
		return ciauth.Identity{Provider: provider, Tenant: tenant, RunID: "1", RunAttempt: 1, Source: source, Visibility: visibility, Trusted: trusted, ExpiresAt: now.Add(time.Hour).Unix()}
	}
	const repo = "github.com/owner/repo"
	verifier := tenantVerifier{
		"public":        job(ciauth.GitHub, "42", repo, "public", true),
		"renamed":       job(ciauth.GitHub, "42", "github.com/owner/renamed", "public", true),
		"outsider":      job(ciauth.GitHub, "42", repo, "public", false),
		"private":       job(ciauth.GitHub, "44", "github.com/owner/private", "private", true),
		"gitlab":        job(ciauth.GitLab, "gitlab:gitlab.com:1", "gitlab.com/group/app", "public", true),
		"buildkite":     job(ciauth.Buildkite, "buildkite:o:p", "", "", true),
		"fork":          job(ciauth.Buildkite, "buildkite:o:p", "", "", false),
		"buildkite-new": job(ciauth.Buildkite, "buildkite:o:q", "", "", true),
		"unlisted":      job(ciauth.GitHub, "43", "github.com/other/repo", "public", true),
	}
	h := &Handler{
		Enabled: true, Verifier: verifier, Index: &tenantIndex{}, Blobs: tenantBlobs{}, Tenants: store,
		Allowlist: map[string]*int64{"42": nil, "44": nil, "gitlab:gitlab.com:1": nil, "buildkite:o:p": nil, "buildkite:o:q": nil},
		Release:   map[ciauth.Provider]bool{ciauth.GitHub: true, ciauth.Buildkite: true},
		Public: func(_ context.Context, source string) (bool, error) {
			return source == repo, nil
		},
	}
	return h, store
}

// session posts body and returns the status, the refusal or custody, and any key.
func session(t *testing.T, h *Handler, token, body string) (int, string, string) {
	t.Helper()
	code, raw := jobRequest(h, token, "POST", sessionPath, body)
	var out struct{ Refusal, Custody, Key string }
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("%s: %s", token, raw)
		}
	}
	return code, out.Refusal + out.Custody, out.Key
}

func TestSessionReleasesKeysForPublicProjects(t *testing.T) {
	h, _ := sessionFixture(t)
	const none, customer = `{"custody":"none"}`, `{"custody":"customer"}`
	kite := `{"custody":"none","source":"git@github.com:owner/repo.git"}`
	code, custody, key := session(t, h, "public", none)
	if code != 200 || custody != "stoop" || !regexp.MustCompile(`^stoopsk1_[A-Za-z0-9_-]{43}$`).MatchString(key) {
		t.Fatalf("public project: %d %s %q", code, custody, key)
	}
	if _, _, again := session(t, h, "public", none); again != key {
		t.Fatal("the tenant's key changed")
	}
	for _, step := range []struct {
		token, body string
		code        int
		want        string
	}{
		{"private", none, 403, "custody"},
		{"gitlab", none, 403, "custody"}, // Release is off for GitLab.
		{"renamed", none, 403, "source"},
		{"outsider", none, 403, "untrusted"},
		{"outsider", customer, 200, "customer"},
		{"unlisted", none, 404, "tenant"},
		{"public", `{}`, 400, ""},
		{"public", `{"custody":"stoop"}`, 400, ""},
		{"public", `{"custody":"none","source":"github.com/owner/repo"}`, 400, ""},
		{"buildkite", none, 403, "source"},
		// A fork branch gets no key, and a private source none either.
		{"fork", kite, 403, "untrusted"},
		{"buildkite-new", `{"custody":"none","source":"github.com/owner/private"}`, 403, "custody"},
		{"buildkite", kite, 200, "stoop"},
		// A tenant that brings a key is never handed one again.
		{"public", customer, 200, "customer"},
		{"public", none, 403, "custody"},
	} {
		code, got, released := session(t, h, step.token, step.body)
		if code != step.code || got != step.want || (released != "") != (step.want == "stoop") {
			t.Errorf("%s %s: %d %q key=%t", step.token, step.body, code, got, released != "")
		}
	}
	if code, _ := jobRequest(h, "public", "GET", sessionPath, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET session: %d", code)
	}
	h.Tenants = nil
	if code, _ := jobRequest(h, "public", "POST", sessionPath, none); code != http.StatusNotFound {
		t.Errorf("session served while off: %d", code)
	}
}

func TestBuildkiteWritesNeedSettledCustody(t *testing.T) {
	h, _ := sessionFixture(t)
	write := func(token string) string {
		code, body := jobRequest(h, token, "POST", "/v1/blobs:missing", `{}`)
		return strconv.Itoa(code) + " " + body
	}
	const refused = `403 {"refusal":"custody"}`
	if got := write("buildkite-new"); got != refused {
		t.Fatalf("before any session: %s", got)
	}
	// A private source gets no key, so its writes stay refused.
	session(t, h, "buildkite-new", `{"custody":"none","source":"github.com/owner/private"}`)
	if got := write("buildkite-new"); got != refused {
		t.Fatalf("private source: %s", got)
	}
	session(t, h, "buildkite-new", `{"custody":"customer","source":"github.com/owner/private"}`)
	if got := write("buildkite-new"); !strings.HasPrefix(got, "400 ") {
		t.Fatalf("customer key: %s", got)
	}
	if got := write("fork"); got != `403 {"refusal":"untrusted"}` {
		t.Fatalf("fork: %s", got)
	}
}

func TestPublicProbe(t *testing.T) {
	var asked []string
	status, contentType, location := 200, "application/x-git-upload-pack-advertisement", ""
	probe := NewPublicProbe(roundTripper(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		if r.Header.Get("Authorization") != "" {
			t.Error("probe sent a credential")
		}
		header := http.Header{"Content-Type": {contentType}}
		if location != "" {
			header.Set("Location", location)
		}
		return &http.Response{StatusCode: status, Header: header, Body: http.NoBody, Request: r}, nil
	}))
	for _, tc := range []struct {
		source        string
		status        int
		kind          string
		public, fails bool
	}{
		{"github.com/owner/repo", 200, "application/x-git-upload-pack-advertisement", true, false},
		{"gitlab.com/group/sub/app", 401, "text/plain", false, false},
		{"bitbucket.org/team/app", 301, "text/html", false, false},
		{"github.com/owner/repo", 200, "text/html", false, false},
		{"github.com/owner/repo", 429, "text/plain", false, true},
		{"github.com/owner/repo", 503, "text/plain", false, true},
		{"github.example.com/owner/repo", 200, "application/x-git-upload-pack-advertisement", false, false},
		{"github.com:8443/owner/repo", 200, "application/x-git-upload-pack-advertisement", false, false},
	} {
		status, contentType, location = tc.status, tc.kind, ""
		if status == 301 {
			location = "https://bitbucket.org/elsewhere"
		}
		public, err := probe(t.Context(), tc.source)
		if public != tc.public || (err != nil) != tc.fails {
			t.Errorf("%s %d %s: %v %v", tc.source, tc.status, tc.kind, public, err)
		}
	}
	// Only the fixed hosts are ever asked, and redirects are not followed.
	want := []string{
		"https://github.com/owner/repo.git/info/refs?service=git-upload-pack",
		"https://gitlab.com/group/sub/app.git/info/refs?service=git-upload-pack",
		"https://bitbucket.org/team/app.git/info/refs?service=git-upload-pack",
	}
	if len(asked) != 6 || !slices.Equal(asked[:3], want) {
		t.Errorf("asked %q", asked)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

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
	// A denied CircleCI project stays denied whatever source it builds.
	h.Deny["circleci:o:p"] = true
	check("circleci:o:p:github.com~owner~repo", false, nil)
	check("circleci:o:q:github.com~owner~repo", true, &open)
}

func TestFirestorePinnedSource(t *testing.T) {
	store := &Firestore{Client: quotaTestDB(t)}
	now := time.Now().UTC()
	const tenant = "gitlab:gitlab.example:8443:42"
	for _, step := range []struct {
		source string
		want   bool
	}{{"host/a", true}, {"host/a", true}, {"host/b", false}, {"host/a", true}} {
		if got, err := store.Enroll(t.Context(), tenant, step.source, true, false, now); err != nil || got.Pinned != step.want {
			t.Fatalf("%s: %v %v", step.source, got, err)
		}
	}
	// Deleting the record is the operator's reset.
	if _, err := store.Client.Collection("tenants").Doc(tenant).Delete(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Enroll(t.Context(), tenant, "host/b", true, false, now); err != nil || !got.Pinned {
		t.Fatalf("after reset: %v %v", got, err)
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
