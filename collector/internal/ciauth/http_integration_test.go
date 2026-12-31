package ciauth_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/passes"
)

// metadataTransport models the public discovery and JWKS endpoints in memory.
// GitLab: https://gitlab.com/.well-known/openid-configuration
// CircleCI: https://oidc.circleci.com/org/<org>/.well-known/openid-configuration
// Buildkite: https://agent.buildkite.com/.well-known/openid-configuration
// GitHub: https://token.actions.githubusercontent.com/.well-known/openid-configuration
// All four advertise RS256. Their real issuer and JWKS URL shapes are used here.
type metadataTransport struct {
	mu        sync.Mutex
	responses map[string]string
	requested []string
}

func (m *metadataTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requested = append(m.requested, r.URL.String())
	body, ok := m.responses[r.URL.String()]
	if !ok {
		return nil, fmt.Errorf("unexpected network request: %s", r.URL)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

type pathIndex struct {
	passes.Index
	contents          map[string]string
	allowed, accessed []string
}

func (i *pathIndex) Allow(_ context.Context, tenant string, _ time.Time) (bool, error) {
	i.allowed = append(i.allowed, tenant)
	return true, nil
}

func (i *pathIndex) Pathsets(_ context.Context, tenant, key, cursor string, _ time.Time) (passes.PathsetPage, error) {
	i.accessed = append(i.accessed, tenant)
	return passes.PathsetPage{Pathsets: []passes.Pathset{{ID: i.contents[tenant], BlobHash: key}}}, nil
}

type blobs struct{ passes.Blobs }

func token(t *testing.T, key *rsa.PrivateKey, claims map[string]any, alg string) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]string{"alg": alg, "kid": "test-key"})
	payload, _ := json.Marshal(claims)
	text := encode(header) + "." + encode(payload)
	hash := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return text + "." + encode(signature)
}

func jwks(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "kid": "test-key", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestSignedProviderTokensThroughPassHandler(t *testing.T) {
	const audience = "https://passes.example"
	const org = "12345678-1234-1234-1234-123456789abc"
	const project = "abcdef01-1234-1234-1234-123456789abc"
	const workflow = "abcdef02-1234-1234-1234-123456789abc"
	const github = "https://token.actions.githubusercontent.com"
	const gitlab = "https://gitlab.com"
	const circle = "https://oidc.circleci.com/org/" + org
	const buildkite = "https://agent.buildkite.com"
	const bitbucket = "https://api.bitbucket.org/2.0/workspaces/acme/pipelines-config/identity/oidc"

	// Keys are generated for this test only; the transport never contacts the network.
	keys := map[string]*rsa.PrivateKey{}
	for _, issuer := range []string{github, gitlab, circle, buildkite, bitbucket} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		keys[issuer] = key
	}
	transport := &metadataTransport{responses: map[string]string{}}
	addIssuer := func(issuer, keyURL string) {
		data, _ := json.Marshal(map[string]any{"issuer": issuer, "jwks_uri": keyURL, "id_token_signing_alg_values_supported": []string{"RS256"}})
		transport.responses[issuer+"/.well-known/openid-configuration"] = string(data)
		transport.responses[keyURL] = jwks(t, keys[issuer])
	}
	addIssuer(github, github+"/.well-known/jwks")
	addIssuer(gitlab, gitlab+"/oauth/discovery/keys")
	addIssuer(circle, circle+"/.well-known/jwks-pub.json")
	addIssuer(buildkite, buildkite+"/.well-known/jwks")
	addIssuer(bitbucket, bitbucket+"/keys.json")
	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = original })

	cfg := ciauth.Config{Audience: audience, GitLab: []string{gitlab}, CircleCI: &ciauth.CircleCIConfig{OrgID: org}, Buildkite: true, Bitbucket: true}
	verifier, err := ciauth.New(cfg, oidc.New(audience))
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{
		"42":                   "github-proof",
		"gitlab:gitlab.com:42": "gitlab-proof",
		"circleci:" + org + ":" + project + ":github.com~owner~repo": "circleci-proof",
		"buildkite:" + org + ":" + project:                           "buildkite-proof",
		"bitbucket:" + org + ":" + project:                           "bitbucket-proof",
	}
	index := &pathIndex{contents: contents}
	allowlist := map[string]*int64{}
	for tenant := range contents {
		allowlist[tenant] = nil
	}
	h := &passes.Handler{Enabled: true, Verifier: verifier, Index: index, Blobs: blobs{}, Allowlist: allowlist}
	claims := func(issuer string) map[string]any {
		return map[string]any{"iss": issuer, "sub": "job", "aud": audience, "iat": time.Now().Unix(), "nbf": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	}
	gh := claims(github)
	gh["repository"] = "example/project"
	gh["repository_id"] = "42"
	gh["repository_owner_id"] = "1"
	gh["run_id"] = "123"
	gh["run_attempt"] = "1"
	gl := claims(gitlab)
	gl["project_id"] = "42"
	gl["pipeline_id"] = "123"
	gl["ci_config_ref_uri"] = nil
	gl["ci_config_sha"] = nil
	cc := claims(circle)
	cc["oidc.circleci.com/org-id"] = org
	cc["oidc.circleci.com/project-id"] = project
	cc["oidc.circleci.com/workflow-id"] = workflow
	cc["oidc.circleci.com/checkout-source"] = "github.com/owner/repo"
	bk := claims(buildkite)
	bk["organization_id"] = org
	bk["pipeline_id"] = project
	bk["build_number"] = 123
	// A step's custom audience rides beside Bitbucket's own, in one token.
	bb := claims(bitbucket)
	// The same token may also name the report service.
	bb["aud"] = []string{"ari:cloud:bitbucket::workspace/" + org, audience, "https://reports.stoop.build/v1/jobs"}
	bb["workspaceUuid"] = "{" + org + "}"
	bb["repositoryUuid"] = "{" + project + "}"
	const pipelineID = "abcdef03-1234-1234-1234-123456789abc"
	bb["pipelineUuid"] = "{" + pipelineID + "}"
	bb["pipelineRunUuid"] = "{" + workflow + "}"
	bb["stepUuid"] = "{" + workflow + "}"
	bitbucketID, err := verifier.Verify(t.Context(), token(t, keys[bitbucket], bb, "RS256"))
	if err != nil || bitbucketID.PipelineID != pipelineID || bitbucketID.RunID != workflow {
		t.Fatalf("Bitbucket pipeline and run IDs: %s %s %v", bitbucketID.PipelineID, bitbucketID.RunID, err)
	}
	request := func(bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		name, issuer, tenant string
		claims               map[string]any
	}{
		{"github", github, "42", gh},
		{"gitlab", gitlab, "gitlab:gitlab.com:42", gl},
		{"circleci", circle, "circleci:" + org + ":" + project + ":github.com~owner~repo", cc},
		{"buildkite", buildkite, "buildkite:" + org + ":" + project, bk},
		{"bitbucket", bitbucket, "bitbucket:" + org + ":" + project, bb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(token(t, keys[tc.issuer], tc.claims, "RS256"))
			var page passes.PathsetPage
			if e := json.Unmarshal(w.Body.Bytes(), &page); e != nil || w.Code != http.StatusOK || len(page.Pathsets) != 1 || page.Pathsets[0].ID != contents[tc.tenant] {
				t.Fatalf("status=%d result=%s error=%v", w.Code, w.Body.String(), e)
			}
			if index.allowed[len(index.allowed)-1] != tc.tenant || index.accessed[len(index.accessed)-1] != tc.tenant {
				t.Fatalf("wrong tenant: allowed=%v accessed=%v", index.allowed, index.accessed)
			}
		})
	}
	// The same GitLab project ID as GitHub must not read GitHub's stored proof.
	delete(allowlist, "gitlab:gitlab.com:42")
	before := len(index.accessed)
	if w := request(token(t, keys[gitlab], gl, "RS256")); w.Code != http.StatusNotFound || len(index.accessed) != before {
		t.Fatalf("unallowlisted tenant status=%d", w.Code)
	}
	if w := request(token(t, keys[github], gh, "RS256")); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "github-proof") {
		t.Fatalf("GitHub tenant changed: %d %s", w.Code, w.Body.String())
	}
	allowlist["gitlab:gitlab.com:42"] = nil

	githubOnly, err := ciauth.New(ciauth.Config{Audience: audience}, oidc.New(audience))
	if err != nil {
		t.Fatal(err)
	}
	h.Verifier = githubOnly
	before = len(index.accessed)
	if w := request(token(t, keys[gitlab], gl, "RS256")); w.Code != http.StatusUnauthorized || len(index.accessed) != before {
		t.Fatalf("disabled provider status=%d", w.Code)
	}
	if w := request(token(t, keys[github], gh, "RS256")); w.Code != http.StatusOK {
		t.Fatalf("GitHub-only configuration status=%d", w.Code)
	}
	h.Verifier = verifier

	// What the service learns of a Bitbucket repository comes from its IDs.
	for claim, visibility := range map[any]string{nil: "", true: "private", "false": "public"} {
		bb["isPrivateRepository"] = claim
		id, err := verifier.Verify(context.Background(), token(t, keys[bitbucket], bb, "RS256"))
		if err != nil || id.Source != "bitbucket.org/{"+org+"}/{"+project+"}" || id.Visibility != visibility || id.OwnerID != org || id.JobID != workflow || !id.Trusted {
			t.Fatalf("claim %v: identity=%+v error=%v", claim, id, err)
		}
	}
	delete(bb, "isPrivateRepository")

	copyClaims := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	// A fork's job running under another project is refused, not isolated.
	fork := copyClaims(gl)
	fork["source_project_id"] = "43"
	before = len(index.accessed)
	if w := request(token(t, keys[gitlab], fork, "RS256")); w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != `{"refusal":"untrusted"}` || len(index.accessed) != before {
		t.Fatalf("fork status=%d body=%s", w.Code, w.Body.String())
	}

	wrongAudience := copyClaims(gl)
	wrongAudience["aud"] = "https://other.example"
	unlistedHost := copyClaims(gl)
	unlistedHost["iss"] = "https://gitlab.unlisted.example"
	wrongOrg := copyClaims(cc)
	wrongOrg["oidc.circleci.com/org-id"] = project
	wrongIssuer := copyClaims(bk)
	wrongIssuer["iss"] = "https://other.example"
	missingProject := copyClaims(bk)
	delete(missingProject, "pipeline_id")
	wrongBuildNumber := copyClaims(bk)
	wrongBuildNumber["build_number"] = "123"
	// A token also addressed to someone else could be replayed by them.
	shared := copyClaims(bb)
	shared["aud"] = []string{audience, "https://vault.example"}
	unnamed := copyClaims(bb)
	unnamed["aud"] = []string{"ari:cloud:bitbucket::workspace/" + org}
	otherHost := copyClaims(bb)
	otherHost["iss"] = "https://api.bitbucket.example/2.0/workspaces/acme/pipelines-config/identity/oidc"
	otherPath := copyClaims(bb)
	otherPath["iss"] = "https://api.bitbucket.org/2.0/workspaces/../pipelines-config/identity/oidc"
	listedElsewhere := copyClaims(gl)
	listedElsewhere["aud"] = []string{audience}
	unbraced := copyClaims(bb)
	unbraced["repositoryUuid"] = project
	noStep := copyClaims(bb)
	delete(noStep, "stepUuid")
	oddVisibility := copyClaims(bb)
	oddVisibility["isPrivateRepository"] = "maybe"
	for _, tc := range []struct {
		name, issuer, alg string
		claims            map[string]any
		key               *rsa.PrivateKey
	}{
		{"wrong audience", gitlab, "RS256", wrongAudience, keys[gitlab]},
		{"unlisted host", gitlab, "RS256", unlistedHost, keys[gitlab]},
		{"wrong org", circle, "RS256", wrongOrg, keys[circle]},
		{"wrong issuer", buildkite, "RS256", wrongIssuer, keys[buildkite]},
		{"missing project", buildkite, "RS256", missingProject, keys[buildkite]},
		{"wrong claim type", buildkite, "RS256", wrongBuildNumber, keys[buildkite]},
		{"wrong algorithm", gitlab, "HS256", gl, keys[gitlab]},
		{"wrong signature", gitlab, "RS256", gl, keys[github]},
		{"another audience", bitbucket, "RS256", shared, keys[bitbucket]},
		{"not addressed here", bitbucket, "RS256", unnamed, keys[bitbucket]},
		{"another Bitbucket host", bitbucket, "RS256", otherHost, keys[bitbucket]},
		{"another Bitbucket path", bitbucket, "RS256", otherPath, keys[bitbucket]},
		{"audience list elsewhere", gitlab, "RS256", listedElsewhere, keys[gitlab]},
		{"unbraced repository", bitbucket, "RS256", unbraced, keys[bitbucket]},
		{"missing step", bitbucket, "RS256", noStep, keys[bitbucket]},
		{"unreadable visibility", bitbucket, "RS256", oddVisibility, keys[bitbucket]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(index.accessed)
			w := request(token(t, tc.key, tc.claims, tc.alg))
			if w.Code != http.StatusUnauthorized || len(index.accessed) != before {
				t.Fatalf("status=%d accessed=%v", w.Code, index.accessed)
			}
		})
	}
	// A discovery failure must not grant access or be treated as an absent proof.
	delete(transport.responses, buildkite+"/.well-known/openid-configuration")
	unavailable, err := ciauth.New(cfg, oidc.New(audience))
	if err != nil {
		t.Fatal(err)
	}
	h.Verifier = unavailable
	before = len(index.accessed)
	if w := request(token(t, keys[buildkite], bk, "RS256")); w.Code != http.StatusServiceUnavailable || len(index.accessed) != before {
		t.Fatalf("unavailable discovery status=%d", w.Code)
	}

	// A discovery document cannot redirect key retrieval to an attacker host.
	transport.responses[gitlab+"/.well-known/openid-configuration"] = `{"issuer":"https://gitlab.com","jwks_uri":"https://other.example/keys"}`
	fresh, err := ciauth.New(cfg, oidc.New(audience))
	if err != nil {
		t.Fatal(err)
	}
	h.Verifier = fresh
	if w := request(token(t, keys[gitlab], gl, "RS256")); w.Code != http.StatusUnauthorized {
		t.Fatalf("cross-host JWKS status=%d", w.Code)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	for _, url := range transport.requested {
		if strings.Contains(url, "other.example") {
			t.Fatalf("unexpected external request: %s", url)
		}
	}
}
