package ciauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type githubFake struct{}

func (githubFake) Verify(_ context.Context, _ string) (oidc.Identity, error) {
	return oidc.Identity{Repository: "owner/repo", RepositoryID: "42", RunID: "123", RunAttempt: "1", ExpiresAt: time.Now().Add(time.Hour).Unix()}, nil
}

func sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any, alg string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": "test"})
	b, _ := json.Marshal(claims)
	text := enc(h) + "." + enc(b)
	hash := sha256.Sum256([]byte(text))
	s, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if e != nil {
		t.Fatal(e)
	}
	return text + "." + enc(s)
}

func TestProviderVerification(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	var crossHost bool
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		if strings.Contains(r.URL.Path, "openid-configuration") {
			if strings.HasPrefix(r.URL.Path, "/org/") {
				issuer += strings.TrimSuffix(r.URL.Path, "/.well-known/openid-configuration")
			}
			jwks := issuer + "/keys"
			if crossHost {
				jwks = "https://elsewhere.invalid/keys"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": jwks})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	defer server.Close()
	gitlab := server.URL
	org := "12345678-1234-1234-1234-123456789abc"
	project := "abcdef01-1234-1234-1234-123456789abc"
	workflow := "abcdef02-1234-1234-1234-123456789abc"
	aud := "https://passes.invalid"
	cfg := Config{Audience: aud, GitLab: &struct {
		Issuer string `json:"issuer"`
	}{gitlab}, CircleCI: &struct {
		OrgID string `json:"org_id"`
	}{org}, Buildkite: true}
	v, e := New(cfg, oidc.New(aud))
	if e != nil {
		t.Fatal(e)
	}
	v.github = githubFake{}
	transport := server.Client().Transport
	dest, _ := url.Parse(server.URL)
	v.client = &http.Client{Timeout: time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		u := *r.URL
		clone.Host = u.Host
		u.Host = dest.Host
		clone.URL = &u
		return transport.RoundTrip(clone)
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	common := func(iss string) map[string]any {
		return map[string]any{"iss": iss, "aud": aud, "sub": "job", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
	}
	tests := []struct {
		name        string
		claims      map[string]any
		tenant, run string
	}{}
	g := common(gitlab)
	g["project_id"] = "42"
	g["pipeline_id"] = "321"
	tests = append(tests, struct {
		name        string
		claims      map[string]any
		tenant, run string
	}{"gitlab", g, "gitlab:" + dest.Host + ":42", "321"})
	c := common("https://oidc.circleci.com/org/" + org)
	c["oidc.circleci.com/org-id"] = org
	c["oidc.circleci.com/project-id"] = project
	c["oidc.circleci.com/workflow-id"] = workflow
	tests = append(tests, struct {
		name        string
		claims      map[string]any
		tenant, run string
	}{"circleci", c, "circleci:" + org + ":" + project, workflow})
	b := common(buildkiteIssuer)
	b["organization_id"] = org
	b["pipeline_id"] = project
	b["build_number"] = 5
	tests = append(tests, struct {
		name        string
		claims      map[string]any
		tenant, run string
	}{"buildkite", b, "buildkite:" + org + ":" + project, "5"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, e := v.Verify(context.Background(), sign(t, key, tt.claims, "RS256"))
			if e != nil || id.Tenant != tt.tenant || id.RunID != tt.run || !v.ValidTenant(id.Tenant) {
				t.Fatalf("identity=%+v error=%v", id, e)
			}
			if id.Tenant == "42" {
				t.Fatal("provider collision")
			}
			for _, bad := range []struct {
				k   string
				val any
			}{{"aud", []string{aud}}, {"iss", "https://unconfigured.invalid"}, {"exp", "123"}, {"iat", nil}} {
				copy := map[string]any{}
				for k, val := range tt.claims {
					copy[k] = val
				}
				copy[bad.k] = bad.val
				if _, e := v.Verify(context.Background(), sign(t, key, copy, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
					t.Fatalf("%s accepted: %v", bad.k, e)
				}
			}
			if _, e := v.Verify(context.Background(), sign(t, key, tt.claims, "HS256")); !errors.Is(e, oidc.ErrInvalid) {
				t.Fatal("accepted wrong algorithm")
			}
		})
	}
	for _, tc := range []struct {
		base    map[string]any
		missing string
	}{{g, "project_id"}, {g, "pipeline_id"}, {c, "oidc.circleci.com/project-id"}, {c, "oidc.circleci.com/workflow-id"}, {b, "pipeline_id"}, {b, "organization_id"}, {b, "build_number"}} {
		copy := map[string]any{}
		for k, val := range tc.base {
			copy[k] = val
		}
		delete(copy, tc.missing)
		if _, e := v.Verify(context.Background(), sign(t, key, copy, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
			t.Errorf("missing %s: %v", tc.missing, e)
		}
	}
	for _, bad := range []struct {
		name  string
		value any
	}{{"exp", time.Now().Add(-2 * time.Minute).Unix()}, {"iat", time.Now().Add(2 * time.Minute).Unix()}, {"nbf", time.Now().Add(2 * time.Minute).Unix()}} {
		copy := map[string]any{}
		for k, value := range g {
			copy[k] = value
		}
		copy[bad.name] = bad.value
		if _, e := v.Verify(context.Background(), sign(t, key, copy, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
			t.Errorf("accepted invalid %s: %v", bad.name, e)
		}
	}
	nullable := map[string]any{}
	for k, value := range g {
		nullable[k] = value
	}
	nullable["ci_config_ref_uri"], nullable["ci_config_sha"] = nil, nil
	if _, e := v.Verify(context.Background(), sign(t, key, nullable, "RS256")); e != nil {
		t.Fatalf("valid nullable GitLab configuration claims rejected: %v", e)
	}
	otherKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := v.Verify(context.Background(), sign(t, otherKey, g, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Fatal("accepted a token with an invalid signature")
	}
	c2 := map[string]any{}
	for k, val := range c {
		c2[k] = val
	}
	c2["oidc.circleci.com/org-id"] = project
	if _, e := v.Verify(context.Background(), sign(t, key, c2, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Error("accepted mismatched org")
	}
	gh := common(githubIssuer)
	id, e := v.Verify(context.Background(), sign(t, key, gh, "RS256"))
	if e != nil || id.Tenant != "42" || id.Provider != GitHub || id.Repository != "owner/repo" {
		t.Fatalf("github=%+v %v", id, e)
	}
	crossHost = true
	v.caches = map[string]*keyCache{}
	if _, e := v.Verify(context.Background(), sign(t, key, g, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Fatalf("cross-host key accepted: %v", e)
	}
	if _, e := v.Verify(context.Background(), sign(t, key, g, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Fatalf("cached cross-host key failure: %v", e)
	}
}

func TestProviderConfiguration(t *testing.T) {
	aud := "https://passes.invalid"
	cfg, e := ParseProviders(`{"gitlab":{"issuer":"https://gitlab.example"},"circleci":{"org_id":"12345678-1234-1234-1234-123456789abc"},"buildkite":{}}`, aud)
	if e != nil {
		t.Fatal(e)
	}
	v, e := New(cfg, oidc.New(aud))
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"42", "gitlab:gitlab.example:42", "circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc", "buildkite:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc"} {
		if !v.ValidTenant(s) {
			t.Errorf("rejected %s", s)
		}
	}
	for _, s := range []string{"01", "gitlab:other.invalid:42", "gitlab:gitlab.example:0", "circleci:abcdef01-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc", "buildkite:x:y"} {
		if v.ValidTenant(s) {
			t.Errorf("accepted %s", s)
		}
	}
	for _, raw := range []string{`{"gitlab":null}`, `{"buildkite":{"extra":1}}`, `{"unknown":{}}`, `{"buildkite":{},"buildkite":{}}`, `{"circleci":{"org_id":"bad"}}`, `{"gitlab":{"issuer":"http://example.invalid"}}`} {
		c, e := ParseProviders(raw, aud)
		if e == nil {
			_, e = New(c, oidc.New(aud))
		}
		if e == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
