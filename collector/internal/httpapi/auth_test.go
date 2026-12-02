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
	token := signedToken(t, rsaKey, "https://metrics.stoop.build")
	deleteToken := signedToken(t, rsaKey, "https://metrics.stoop.build/v1/delete")
	if w := authRequest(h, "/v1/delete", token); w.Code != http.StatusUnauthorized {
		t.Fatalf("claim token deleted: %d", w.Code)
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
	if w := authRequest(h, "/v1/claim", deleteToken); w.Code != http.StatusUnauthorized {
		t.Fatalf("delete token claimed: %d", w.Code)
	}
	for range 2 {
		w := authRequest(h, "/v1/claim", token)
		if w.Code != 200 || w.Body.String() != `{"badge":"xcgtpn6acuqzp2t6vefz63r7ar"}` {
			t.Fatalf("claim=%d %s", w.Code, w.Body.String())
		}
	}
	w := authRequest(h, "/v1/delete", deleteToken)
	if w.Code != 200 || w.Body.String() != `{"deleted_jobs":3,"complete":true}` {
		t.Fatalf("delete=%d %s", w.Code, w.Body.String())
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
	w = authRequest(h, "/v1/claim", "")
	if w.Code != 401 || w.Body.Len() != 0 {
		t.Fatalf("missing token=%d", w.Code)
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
		w := authRequest(h, "/v1/claim", "token")
		if w.Code != tc.want || w.Body.Len() != 0 {
			t.Fatalf("status=%d", w.Code)
		}
	}
}
