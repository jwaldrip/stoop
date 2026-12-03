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
	body, _ := json.Marshal(map[string]any{"iss": "https://token.actions.githubusercontent.com", "aud": audience, "repository": "Example/Repo", "exp": now + 600, "nbf": now - 1, "iat": now - 1})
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
	project, _ := identity.RepositoryProject("Example/Repo")
	pkey, _ := identity.PKey(key, project)
	if pkey != "xcgtpn6acuqzp2t6vefz63r7ar" {
		t.Fatalf("pkey=%s", pkey)
	}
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
	h := &Handler{ClaimVerifier: oidc.New("https://metrics.stoop.build"), DeleteVerifier: oidc.New("https://metrics.stoop.build/v1/delete"), Store: db, Key: key, Limits: limits.New(nil), Logs: logs}
	server := httptest.NewServer(h)
	defer server.Close()
	httpClient := &http.Client{Transport: original}
	type response struct {
		code int
		body string
	}
	call := func(path, token string) response {
		req, err := http.NewRequest(http.MethodPost, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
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
		if w.code != 200 || w.body != `{"badge":"xcgtpn6acuqzp2t6vefz63r7ar"}` {
			t.Fatalf("claim=%d %s", w.code, w.body)
		}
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

func (v fakeVerifier) Verify(context.Context, string) (string, error) { return "", v.err }
func TestVerifierFailureClasses(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{oidc.ErrInvalid, 401}, {oidc.ErrUnavailable, 503}} {
		h := &Handler{ClaimVerifier: fakeVerifier{tc.err}, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}}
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

func (v *countingVerifier) Verify(context.Context, string) (string, error) {
	v.calls++
	return "Example/Repo", v.err
}

func TestMalformedAuthorizationDoesNotSpendAuthCapacity(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	verifier := &countingVerifier{}
	h := &Handler{ClaimVerifier: verifier, DeleteVerifier: verifier, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(func() time.Time { return now }), Logs: &logx.Counters{}}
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
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || verifier.calls != 30 {
		t.Fatalf("pre-auth quota: status=%d verifier calls=%d", w.Code, verifier.calls)
	}
}

func TestForgedTokensHaveBoundedPreAuthCapacity(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	forged := &countingVerifier{err: oidc.ErrInvalid}
	valid := &countingVerifier{}
	h := &Handler{ClaimVerifier: forged, DeleteVerifier: valid, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(func() time.Time { return now }), Logs: &logx.Counters{}}
	for i := range 30 {
		if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusUnauthorized {
			t.Fatalf("forgery %d: status=%d", i, w.Code)
		}
	}
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || forged.calls != 30 {
		t.Fatalf("pre-auth limit: status=%d verifier calls=%d", w.Code, forged.calls)
	}
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusTooManyRequests || valid.calls != 0 {
		t.Fatalf("shared pre-auth exhaustion: status=%d verifier calls=%d", w.Code, valid.calls)
	}
	now = now.Add(time.Minute)
	if w := authRequest(h, "/v1/delete", "e30.e30.AA"); w.Code != http.StatusOK {
		t.Fatalf("delete after pre-auth refill: status=%d", w.Code)
	}
}

func TestPostVerificationQuotasAreIndependent(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, exhausted, other string
		take                   func(*limits.Limiter) bool
	}{
		{"claim", "/v1/claim", "/v1/delete", (*limits.Limiter).Claim},
		{"delete", "/v1/delete", "/v1/claim", (*limits.Limiter).Delete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier := &countingVerifier{}
			limiter := limits.New(func() time.Time { return now })
			h := &Handler{ClaimVerifier: verifier, DeleteVerifier: verifier, Store: memory.New(), Key: make([]byte, 32), Limits: limiter, Logs: &logx.Counters{}}
			for range 30 {
				if !tc.take(limiter) {
					t.Fatal("could not exhaust post-verification quota")
				}
			}
			if w := authRequest(h, tc.exhausted, "e30.e30.AA"); w.Code != http.StatusTooManyRequests || verifier.calls != 1 {
				t.Fatalf("exhausted quota: status=%d verifier calls=%d", w.Code, verifier.calls)
			}
			if w := authRequest(h, tc.other, "e30.e30.AA"); w.Code != http.StatusOK {
				t.Fatalf("independent quota: status=%d", w.Code)
			}
		})
	}
}
