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
	"io"
	"maps"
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

type githubFake struct{ event string }

func (f githubFake) Verify(_ context.Context, _ string) (oidc.Identity, error) {
	return oidc.Identity{Repository: "owner/repo", RepositoryID: "42", RunID: "123", RunAttempt: "1", EventName: f.event, ExpiresAt: time.Now().Add(time.Hour).Unix()}, nil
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
	cfg := Config{Audience: aud, GitLab: []string{gitlab}, CircleCI: &CircleCIConfig{OrgID: org}, Buildkite: true}
	v, e := New(cfg, oidc.New(aud))
	if e != nil {
		t.Fatal(e)
	}
	v.github = githubFake{"push"}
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
	c["oidc.circleci.com/checkout-source"] = "github.com/owner/repo"
	tests = append(tests, struct {
		name        string
		claims      map[string]any
		tenant, run string
	}{"circleci", c, "circleci:" + org + ":" + project + ":github.com~owner~repo", workflow})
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
	}{{g, "project_id"}, {g, "pipeline_id"}, {c, "oidc.circleci.com/project-id"}, {c, "oidc.circleci.com/workflow-id"}, {c, "oidc.circleci.com/checkout-source"}, {b, "pipeline_id"}, {b, "organization_id"}, {b, "build_number"}} {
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
	if e != nil || id.Tenant != "42" || id.Provider != GitHub || id.Repository != "owner/repo" || id.Source != "github.com/owner/repo" || !id.Trusted {
		t.Fatalf("github=%+v %v", id, e)
	}
	with := func(base map[string]any, extra map[string]any) map[string]any {
		out := maps.Clone(base)
		maps.Copy(out, extra)
		return out
	}
	id, e = v.Verify(context.Background(), sign(t, key, with(g, map[string]any{"project_path": "group/sub/project", "project_visibility": "private", "job_project_id": "42", "source_project_id": "42"}), "RS256"))
	if e != nil || id.Source != dest.Host+"/group/sub/project" || id.Visibility != "private" || !id.Trusted {
		t.Fatalf("gitlab=%+v %v", id, e)
	}
	// A job running outside the source project runs outside code.
	for _, claim := range []string{"job_project_id", "source_project_id"} {
		if _, e := v.Verify(context.Background(), sign(t, key, with(g, map[string]any{claim: "43"}), "RS256")); !errors.Is(e, ErrUntrusted) {
			t.Errorf("accepted fork %s: %v", claim, e)
		}
	}
	// The root issuer serves CircleCI for the listed organization only.
	root := with(c, map[string]any{"iss": circleIssuer, "oidc.circleci.com/checkout-source": "GitHub.com/owner/repo"})
	id, e = v.Verify(context.Background(), sign(t, key, root, "RS256"))
	if e != nil || id.Tenant != "circleci:"+org+":"+project+":github.com~owner~repo" || id.Source != "github.com/owner/repo" {
		t.Fatalf("circleci root=%+v %v", id, e)
	}
	// A fork's build carries the upstream identity and lands elsewhere.
	fork := with(root, map[string]any{"oidc.circleci.com/checkout-source": "github.com/outsider/repo"})
	if id, e := v.Verify(context.Background(), sign(t, key, fork, "RS256")); e != nil || id.Tenant != "circleci:"+org+":"+project+":github.com~outsider~repo" {
		t.Fatalf("circleci fork=%+v %v", id, e)
	}
	foreign := with(root, map[string]any{"oidc.circleci.com/org-id": project})
	if _, e := v.Verify(context.Background(), sign(t, key, foreign, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Error("accepted another organization at the root issuer")
	}
	v.cfg.CircleCI = &CircleCIConfig{}
	if id, e := v.Verify(context.Background(), sign(t, key, foreign, "RS256")); e != nil || id.Tenant != "circleci:"+project+":"+project+":github.com~owner~repo" {
		t.Fatalf("unrestricted circleci=%+v %v", id, e)
	}
	// Without a listed organization, no organization issuer is fetched.
	if _, e := v.Verify(context.Background(), sign(t, key, c, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Error("accepted an unlisted organization issuer")
	}
	v.cfg.CircleCI = &CircleCIConfig{OrgID: org}
	job := with(g, map[string]any{"aud": "https://jobs.invalid"})
	if _, e := v.Verify(context.Background(), sign(t, key, job, "RS256")); !errors.Is(e, oidc.ErrInvalid) {
		t.Error("accepted an unconfigured job audience")
	}
	v.cfg.JobAudience = "https://jobs.invalid"
	for _, claims := range []map[string]any{job, g} {
		if _, e := v.Verify(context.Background(), sign(t, key, claims, "RS256")); e != nil {
			t.Errorf("rejected audience %v: %v", claims["aud"], e)
		}
	}
	for event, trusted := range map[string]bool{
		"push": true, "pull_request": true, "pull_request_review": true, "merge_group": true, "workflow_dispatch": true, "schedule": true,
		"pull_request_target": false, "issue_comment": false, "workflow_run": false, "issues": false, "discussion_comment": false, "dynamic": false,
	} {
		v.github = githubFake{event}
		if id, e := v.Verify(context.Background(), sign(t, key, gh, "RS256")); e != nil || id.Trusted != trusted {
			t.Errorf("%s trusted=%v %v", event, id.Trusted, e)
		}
	}
	for branch, trusted := range map[string]bool{"main": true, "release/1.0": true, "outsider:main": false, "": false} {
		if id, e := v.Verify(context.Background(), sign(t, key, with(b, map[string]any{"build_branch": branch}), "RS256")); e != nil || id.Trusted != trusted {
			t.Errorf("Buildkite branch %q trusted=%v %v", branch, id.Trusted, e)
		}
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

func TestKeyFetchOutlivesItsCaller(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	aud := "https://passes.invalid"
	gitlab := "https://gitlab.example"
	v, e := New(Config{Audience: aud, GitLab: []string{gitlab}, Buildkite: true}, oidc.New(aud))
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}, 8), make(chan struct{})
	document := func(r *http.Request) string {
		issuer := "https://" + r.URL.Host
		if strings.HasSuffix(r.URL.Path, "openid-configuration") {
			return `{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/keys"}`
		}
		n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		return `{"keys":[{"kty":"RSA","kid":"test","n":"` + n + `","e":"AQAB"}]}`
	}
	v.client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "gitlab.example" {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(document(r))), Header: http.Header{}}, nil
	})}
	claims := func(iss string, extra map[string]any) string {
		out := map[string]any{"iss": iss, "aud": aud, "sub": "job", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
		maps.Copy(out, extra)
		return sign(t, key, out, "RS256")
	}
	gl := claims(gitlab, map[string]any{"project_id": "42", "pipeline_id": "1"})
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, e := v.Verify(ctx, gl); first <- e }()
	<-entered
	cancel()
	if e := <-first; !errors.Is(e, oidc.ErrUnavailable) {
		t.Fatalf("canceled caller: %v", e)
	}
	// A slow issuer holds up no other issuer.
	uuids := "abcdef01-1234-1234-1234-123456789abc"
	bk := claims(buildkiteIssuer, map[string]any{"organization_id": uuids, "pipeline_id": uuids, "build_number": 1})
	if _, e := v.Verify(context.Background(), bk); e != nil {
		t.Fatalf("other issuer: %v", e)
	}
	close(release)
	if _, e := v.Verify(context.Background(), gl); e != nil {
		t.Fatalf("after the canceled caller: %v", e)
	}
}

func TestSource(t *testing.T) {
	for raw, want := range map[string]string{
		"github.com/owner/repo":                    "github.com/owner/repo",
		"https://GitHub.com/owner/repo.git":        "github.com/owner/repo",
		"https://user:secret@example.com/a/b/c/":   "example.com/a/b/c",
		"git@github.com:owner/repo.git":            "github.com/owner/repo",
		"ssh://git@gitlab.example:2222/group/repo": "gitlab.example:2222/group/repo",
		"gitlab.example:8443/group/repo":           "gitlab.example:8443/group/repo",
		"git@example.com:1234/repo":                "example.com/1234/repo",
		"example.com:owner/repo":                   "example.com/owner/repo",
	} {
		if got, ok := Source(raw); !ok || got != want {
			t.Errorf("%s = %q %v", raw, got, ok)
		}
	}
	for _, raw := range []string{"", "github.com", "file:///srv/repo", "https://github.com/a/../b", "github.com/a//b", "git@github.com:owner/repo\n", "https://github.com/a?x=1", strings.Repeat("a", 513)} {
		if got, ok := Source(raw); ok {
			t.Errorf("accepted %q as %q", raw, got)
		}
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
	for _, s := range []string{"42", "gitlab:gitlab.example:42", "circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc:github.com~owner~repo", "buildkite:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc"} {
		if !v.ValidTenant(s) {
			t.Errorf("rejected %s", s)
		}
	}
	for _, s := range []string{
		"01", "gitlab:other.invalid:42", "gitlab:gitlab.example:0", "circleci:abcdef01-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc:github.com~owner~repo",
		"circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc", "circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc:github.com/owner/repo", "buildkite:x:y",
	} {
		if v.ValidTenant(s) {
			t.Errorf("accepted %s", s)
		}
	}
	several, e := ParseProviders(`{"gitlab":{"issuers":["https://gitlab.com","https://gitlab.example:8443"]},"circleci":{}}`, aud)
	if e != nil {
		t.Fatal(e)
	}
	v, e = New(several, oidc.New(aud))
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"gitlab:gitlab.com:42", "gitlab:gitlab.example:8443:42", "circleci:abcdef01-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc:gitlab.example:8443~group~repo"} {
		if !v.ValidTenant(s) {
			t.Errorf("rejected %s", s)
		}
	}
	for _, raw := range []string{`{"gitlab":null}`, `{"gitlab":{"issuers":[]}}`, `{"gitlab":{"issuers":["https://gitlab.com","https://gitlab.com"]}}`, `{"gitlab":{"issuer":"https://gitlab.com","issuers":["https://gitlab.com"]}}`, `{"circleci":{"org_id":""}}`, `{"circleci":{"extra":1}}`, `{"buildkite":{"extra":1}}`, `{"unknown":{}}`, `{"buildkite":{},"buildkite":{}}`, `{"circleci":{"org_id":"bad"}}`, `{"gitlab":{"issuer":"http://example.invalid"}}`} {
		c, e := ParseProviders(raw, aud)
		if e == nil {
			_, e = New(c, oidc.New(aud))
		}
		if e == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
