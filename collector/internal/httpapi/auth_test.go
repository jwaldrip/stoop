package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type localTransport struct {
	base   http.RoundTripper
	target *url.URL
}

func (t localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "token.actions.githubusercontent.com" {
		return nil, errors.New("unexpected host")
	}
	copy := r.Clone(r.Context())
	u := *t.target
	copy.URL = &u
	return t.base.RoundTrip(copy)
}

func signedToken(t *testing.T, key *rsa.PrivateKey, audience string) string {
	t.Helper()
	now := time.Now().Unix()
	head, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "test"})
	body, _ := json.Marshal(map[string]any{"iss": "https://token.actions.githubusercontent.com", "aud": audience, "repository": "Example/Repo", "repository_id": "1296269", "repository_owner_id": "42", "check_run_id": "123", "event_name": "push", "ref": "refs/heads/main", "workflow_ref": "Example/Repo/.github/workflows/ci.yml@refs/heads/main", "exp": now + 600, "nbf": now - 1, "iat": now - 1})
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(head) + "." + enc.EncodeToString(body)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc.EncodeToString(sig)
}

func authRequest(h *Handler, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestClaimAdmissionAndSwitches(t *testing.T) {
	db := &countingAuthStore{Store: memory.New()}
	subject := testIdentity()
	subject.RepositoryID = "999"
	subject.EventName = "workflow_run"
	subject.WorkflowRef = "Example/Repo/.github/workflows/stoop-report.yml@refs/heads/main"
	h := &Handler{ClaimVerifier: reportVerifier{subject: subject}, DeleteVerifier: reportVerifier{subject: subject}, Store: db, Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}, ClaimRouteAccepted: true, ReportPolicy: testPolicy()}
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != 200 {
		t.Fatalf("delegated claim status=%d", w.Code)
	}
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != 410 {
		t.Fatalf("disabled delete status=%d", w.Code)
	}
	for _, deny := range []string{"repo:999", "owner:42"} {
		h.ReportPolicy, _ = ParseDenied(deny)
		if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != 410 {
			t.Fatalf("denied claim %s status=%d", deny, w.Code)
		}
	}
	h.ReportPolicy = testPolicy()
	subject.OwnerID = "43"
	h.ClaimVerifier = reportVerifier{subject: subject}
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != 200 {
		t.Fatalf("other owner claim status=%d", w.Code)
	}
	if db.calls != 0 || db.deletes != 0 {
		t.Fatal("claim or disabled delete touched store")
	}
	h.ClaimRouteAccepted = false
	h.AuthRoutesAccepted = true
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != 410 {
		t.Fatalf("disabled claim status=%d", w.Code)
	}
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != 200 {
		t.Fatalf("enabled delete status=%d", w.Code)
	}
}

func TestClaimAndDeleteAreScoped(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()), "e": "AQAB"}}})
	}))
	defer keyServer.Close()
	target, _ := url.Parse(keyServer.URL)
	original := http.DefaultTransport
	http.DefaultTransport = localTransport{base: original, target: target}
	defer func() { http.DefaultTransport = original }()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	project, _ := identity.RepositoryIDProject("1296269")
	pkey, _ := identity.PKey(key, project)
	db := memory.New()
	ctx := context.Background()
	err = db.Update(ctx, func(tx store.Tx) error {
		for i := range 3 {
			source := store.CI
			if i == 2 {
				source = store.Developer
			}
			if err := tx.PutJob(store.Job{ID: fmt.Sprintf("%032x", i), PKey: pkey, Source: source, Day: "2026-12-01", Seq: 1, Counters: schema.Counters{Checks: 1}}); err != nil {
				return err
			}
		}
		if err := tx.PutJob(store.Job{ID: "other", PKey: "other", Source: store.CI, Day: "2026-12-01", Seq: 1, Counters: schema.Counters{Checks: 1}}); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: pkey})
	})
	if err != nil {
		t.Fatal(err)
	}
	logs := &logx.Counters{}
	h := &Handler{ClaimVerifier: oidc.New("https://metrics.stoop.build"), DeleteVerifier: oidc.New("https://metrics.stoop.build/v1/delete"), Store: db, Key: key, Limits: limits.New(nil), Logs: logs, AuthRoutesAccepted: true, ClaimRouteAccepted: true, ReportPolicy: testPolicy()}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	h.Reads = totals.New(db, func() time.Time { return now }, nil)
	h.BadgeReadsAccepted = true
	server := httptest.NewServer(h)
	defer server.Close()
	httpClient := &http.Client{Transport: original}
	type response struct {
		code int
		body string
	}
	call := func(path, token string, snapshot ...string) response {
		req, err := http.NewRequest(http.MethodPost, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "metrics.stoop.build"
		for _, value := range snapshot {
			req.Header.Add("X-Stoop-Badge-Snapshot", value)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response{res.StatusCode, string(body)}
	}
	token := signedToken(t, rsaKey, "https://metrics.stoop.build")
	deleteToken := signedToken(t, rsaKey, "https://metrics.stoop.build/v1/delete")
	if w := call("/v1/delete", token); w.code != http.StatusUnauthorized {
		t.Fatalf("claim token deleted: %d", w.code)
	}
	if err := db.Update(ctx, func(tx store.Tx) error {
		_, exists, err := tx.Job(fmt.Sprintf("%032x", 0))
		if err != nil {
			return err
		}
		if !exists {
			return errors.New("claim token removed a job")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if w := call("/v1/claim", deleteToken); w.code != http.StatusUnauthorized {
		t.Fatalf("delete token claimed: %d", w.code)
	}
	for range 2 {
		w := call("/v1/claim", token)
		if w.code != 200 || w.body != `{"badge":"`+pkey+`"}` {
			t.Fatalf("claim=%d %s", w.code, w.body)
		}
	}
	for _, invalid := range []string{"", deleteToken} {
		if w := call("/v1/claim", invalid, "1"); w.code != http.StatusUnauthorized || w.body != "" {
			t.Fatalf("snapshot with missing or wrong audience token: status=%d body bytes=%d", w.code, len(w.body))
		}
	}
	for _, malformed := range [][]string{{""}, {"0"}, {"1, 1"}, {"1", "1"}} {
		if w := call("/v1/claim", token, malformed...); w.code != http.StatusBadRequest || w.body != "" {
			t.Fatalf("malformed snapshot header %q: status=%d body bytes=%d", malformed, w.code, len(w.body))
		}
	}
	want := fmt.Sprintf(`{"badge_snapshot":{"as_of":%d,"jobs":2,"net_saved_ms":0}}`, now.Unix())
	if w := call("/v1/claim", token, "1"); w.code != http.StatusOK || w.body != want {
		t.Fatalf("zero-net snapshot: status=%d body bytes=%d", w.code, len(w.body))
	}
	w := call("/v1/delete", deleteToken)
	if w.code != 200 || w.body != `{"deleted_jobs":3,"complete":true}` {
		t.Fatalf("delete=%d %s", w.code, w.body)
	}
	err = db.Update(ctx, func(tx store.Tx) error {
		if _, exists, err := tx.Job(fmt.Sprintf("%032x", 0)); err != nil || exists {
			return errors.New("authorized deletion did not remove a job")
		}
		_, ok, err := tx.Job("other")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("other project removed")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w = call("/v1/claim", "")
	if w.code != 401 || w.body != "" {
		t.Fatalf("missing token=%d", w.code)
	}
	var captured bytes.Buffer
	logs.Flush(&captured)
	for _, marker := range []string{token, deleteToken, "Example/Repo", pkey} {
		if strings.Contains(captured.String(), marker) {
			t.Fatal("sensitive value in logs")
		}
	}
}

type fakeVerifier struct{ err error }

func (v fakeVerifier) Verify(context.Context, string) (oidc.Identity, error) {
	return oidc.Identity{}, v.err
}

func TestVerifierFailureClasses(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{oidc.ErrInvalid, 401}, {oidc.ErrUnavailable, 503}} {
		h := &Handler{ClaimVerifier: fakeVerifier{tc.err}, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}, AuthRoutesAccepted: true, ClaimRouteAccepted: true, ReportPolicy: testPolicy()}
		w := authRequest(h, "/v1/claim", "e30.e30.AA")
		if w.Code != tc.want || w.Body.Len() != 0 {
			t.Fatalf("status=%d", w.Code)
		}
	}
}

type countingVerifier struct {
	calls int
	err   error
}

func (v *countingVerifier) Verify(context.Context, string) (oidc.Identity, error) {
	v.calls++
	return testIdentity(), v.err
}

func TestMalformedAuthorizationDoesNotSpendAuthCapacity(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	verifier := &countingVerifier{}
	h := &Handler{ClaimVerifier: verifier, DeleteVerifier: verifier, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(func() time.Time { return now }), Logs: &logx.Counters{}, AuthRoutesAccepted: true, ClaimRouteAccepted: true, ReportPolicy: testPolicy()}
	headers := [][]string{
		nil,
		{""},
		{"Bearer"},
		{"Basic e30.e30.AA"},
		{"Bearer !token"},
		{"Bearer token"},
		{"Bearer e30.e30"},
		{"Bearer e30..AA"},
		{"Bearer AA.AA.AA.AA"},
		{"Bearer AA.AA.A"},
		{"Bearer =token"},
		{"Bearer token=value"},
		{"Bearer e30.e30.A!"},
		{"Bearer e30.e30.AA extra"},
		{"Bearer\te30.e30.AA"},
		{"Bearer " + strings.Repeat("a", 8193)},
		{"Bearer e30.e30.AA", "Bearer e30.e30.AA"},
	}
	for _, path := range []string{"/v1/claim", "/v1/delete"} {
		for range 40 {
			for _, values := range headers {
				req := httptest.NewRequest(http.MethodPost, path, nil)
				for _, value := range values {
					req.Header.Add("Authorization", value)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("%s malformed header: status=%d", path, w.Code)
				}
			}
		}
	}
	if verifier.calls != 0 {
		t.Fatalf("malformed credentials reached verifier %d times", verifier.calls)
	}
	for _, path := range []string{"/v1/claim", "/v1/delete"} {
		for i := range 15 {
			if w := authRequest(h, path, "e30.e30.AA"); w.Code != http.StatusOK {
				t.Fatalf("%s authorized request %d: status=%d", path, i, w.Code)
			}
		}
	}
	verifier.err = oidc.ErrInvalid
	for i := range 30 {
		if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusUnauthorized {
			t.Fatalf("malformed headers or verified tokens spent pre-auth capacity: request=%d status=%d", i, w.Code)
		}
	}
}

func TestForgedTokensHaveBoundedPreAuthCapacity(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	forged := &countingVerifier{err: oidc.ErrInvalid}
	valid := &countingVerifier{}
	h := &Handler{ClaimVerifier: forged, DeleteVerifier: valid, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(func() time.Time { return now }), Logs: &logx.Counters{}, AuthRoutesAccepted: true, ClaimRouteAccepted: true, ReportPolicy: testPolicy()}
	for i := range 30 {
		if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusUnauthorized {
			t.Fatalf("forgery %d: status=%d", i, w.Code)
		}
	}
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || forged.calls != 30 {
		t.Fatalf("pre-auth limit: status=%d verifier calls=%d", w.Code, forged.calls)
	}
	h.ClaimVerifier = valid
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || valid.calls != 0 {
		t.Fatalf("claim after pre-auth exhaustion: status=%d verifier calls=%d", w.Code, valid.calls)
	}
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || valid.calls != 0 {
		t.Fatalf("shared pre-auth exhaustion: status=%d verifier calls=%d", w.Code, valid.calls)
	}
	now = now.Add(time.Minute)
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusOK {
		t.Fatalf("delete after pre-auth refill: status=%d", w.Code)
	}
}

func TestVerifiedClaimsAndDeleteQuota(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	verifier := &countingVerifier{}
	db := &countingAuthStore{Store: memory.New()}
	h := &Handler{ClaimVerifier: verifier, DeleteVerifier: verifier, Store: db, Key: make([]byte, 32), Limits: limits.New(func() time.Time { return now }), Logs: &logx.Counters{}, AuthRoutesAccepted: true, ClaimRouteAccepted: true, ReportPolicy: testPolicy()}
	for i := range 100 {
		if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusOK {
			t.Fatalf("claim %d: status=%d", i+1, w.Code)
		}
	}
	for i := range 30 {
		if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusOK {
			t.Fatalf("delete %d: status=%d", i+1, w.Code)
		}
	}
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || db.deletes != 30 {
		t.Fatalf("delete limit: status=%d deletes=%d", w.Code, db.deletes)
	}
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusOK || verifier.calls != 132 {
		t.Fatalf("claim after delete limit: status=%d verifier calls=%d", w.Code, verifier.calls)
	}
}

type countingAuthStore struct {
	store.Store
	calls   int
	deletes int
}

func (s *countingAuthStore) Update(ctx context.Context, fn func(store.Tx) error) error {
	s.calls++
	return s.Store.Update(ctx, fn)
}

func (s *countingAuthStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	s.calls++
	return s.Store.Aggregate(ctx, f)
}

func (s *countingAuthStore) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	s.calls++
	return s.Store.Sums(ctx, f)
}

func (s *countingAuthStore) HasProject(ctx context.Context, key string) (bool, error) {
	s.calls++
	return s.Store.HasProject(ctx, key)
}

func (s *countingAuthStore) ProjectsSince(ctx context.Context, day string) (int64, error) {
	s.calls++
	return s.Store.ProjectsSince(ctx, day)
}

func (s *countingAuthStore) Checkpoint(ctx context.Context) (store.Checkpoint, bool, error) {
	s.calls++
	return s.Store.Checkpoint(ctx)
}

func (s *countingAuthStore) Days(ctx context.Context, from, to string) ([]store.Day, error) {
	s.calls++
	return s.Store.Days(ctx, from, to)
}

func (s *countingAuthStore) FirstDay(ctx context.Context, source store.Source, from, to string) (string, bool, error) {
	s.calls++
	return s.Store.FirstDay(ctx, source, from, to)
}

func (s *countingAuthStore) Launch(ctx context.Context) (string, string, error) {
	s.calls++
	return s.Store.Launch(ctx)
}

func (s *countingAuthStore) MarkLaunch(ctx context.Context, source store.Source, day string) error {
	s.calls++
	return s.Store.MarkLaunch(ctx, source, day)
}

func (s *countingAuthStore) DeleteProject(ctx context.Context, key string, max int) (int64, bool, error) {
	s.calls++
	s.deletes++
	return s.Store.DeleteProject(ctx, key, max)
}

type countingAuthBody struct {
	io.Reader
	reads int
}

func (b *countingAuthBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}

func (b *countingAuthBody) Close() error { return nil }

func TestDisabledAuthRoutesAreInert(t *testing.T) {
	for _, enabledPath := range []string{"/v1/claim", "/v1/delete"} {
		t.Run(enabledPath, func(t *testing.T) {
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			claimVerifier, deleteVerifier := &countingVerifier{}, &countingVerifier{}
			db := &countingAuthStore{Store: memory.New()}
			h := &Handler{
				ClaimVerifier:  claimVerifier,
				DeleteVerifier: deleteVerifier,
				Store:          db,
				Key:            make([]byte, 32),
				Limits:         limits.New(func() time.Time { return now }),
				Logs:           &logx.Counters{},
			}
			cases := []struct {
				name, body string
				headers    []string
			}{
				{"no token", "", nil},
				{"no token with body", `{"request":"ignored"}`, nil},
				{"malformed token", "not json", []string{"Bearer !token"}},
				{"valid-looking token", `{"request":"ignored"}`, []string{"Bearer e30.e30.AA"}},
				{"duplicate tokens", "{}", []string{"Bearer e30.e30.AA", "Bearer e30.e30.AA"}},
			}
			for _, path := range []string{"/v1/claim", "/v1/delete", "/v1/claim?ignored=1", "/v1/delete?ignored=1"} {
				for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodPatch} {
					for _, tc := range cases {
						repeats := 1
						if method == http.MethodPost && tc.name == "valid-looking token" {
							repeats = 31
						}
						for range repeats {
							req := httptest.NewRequest(method, path, nil)
							body := &countingAuthBody{Reader: strings.NewReader(tc.body)}
							req.Body = body
							req.ContentLength = int64(len(tc.body))
							req.Header.Set("Content-Type", "application/json")
							for _, header := range tc.headers {
								req.Header.Add("Authorization", header)
							}
							w := httptest.NewRecorder()
							h.ServeHTTP(w, req)
							if w.Code != http.StatusGone || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
								t.Fatalf("%s %s %s: status=%d body=%q headers=%v", method, path, tc.name, w.Code, w.Body.String(), w.Header())
							}
							if _, ok := w.Header()["Allow"]; ok {
								t.Fatalf("%s %s %s: unexpected Allow header: %v", method, path, tc.name, w.Header())
							}
							if body.reads != 0 {
								t.Fatalf("%s %s %s: body read %d times", method, path, tc.name, body.reads)
							}
						}
					}
				}
			}
			for _, path := range []string{"/v1/claim/", "/v1/delete/", "/v1/claims", "/v1/deletes"} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
				if w.Code != http.StatusNotFound {
					t.Fatalf("%s: status=%d, want 404", path, w.Code)
				}
			}
			if claimVerifier.calls != 0 || deleteVerifier.calls != 0 || db.calls != 0 || db.deletes != 0 {
				t.Fatalf("disabled routes reached verifier or store: claim=%d delete=%d store=%d deletes=%d", claimVerifier.calls, deleteVerifier.calls, db.calls, db.deletes)
			}

			h.AuthRoutesAccepted = true
			h.ClaimRouteAccepted = true
			h.ReportPolicy = testPolicy()
			for i := range 30 {
				w := authRequest(h, enabledPath, "e30.e30.AA")
				if w.Code != http.StatusOK {
					t.Fatalf("%s enabled request %d: status=%d body=%q", enabledPath, i, w.Code, w.Body.String())
				}
			}
			wantStatus, wantDeletes := http.StatusOK, 0
			if enabledPath == "/v1/delete" {
				wantStatus, wantDeletes = http.StatusTooManyRequests, 30
			}
			w := authRequest(h, enabledPath, "e30.e30.AA")
			if w.Code != wantStatus {
				t.Fatalf("%s enabled request 31: status=%d, want %d", enabledPath, w.Code, wantStatus)
			}
			if claimVerifier.calls+deleteVerifier.calls != 31 {
				t.Fatalf("%s verifier calls: claim=%d delete=%d", enabledPath, claimVerifier.calls, deleteVerifier.calls)
			}
			if db.calls != wantDeletes || db.deletes != wantDeletes {
				t.Fatalf("%s store calls=%d deletes=%d, want %d", enabledPath, db.calls, db.deletes, wantDeletes)
			}
		})
	}
}
