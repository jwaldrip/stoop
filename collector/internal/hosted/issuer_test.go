package hosted

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type memoryDocuments struct {
	mu   sync.Mutex
	docs map[string]map[string][]byte
}

func (m *memoryDocuments) put(collection, id string, v any) error {
	b, err := json.Marshal(v)
	if m.docs == nil {
		m.docs = map[string]map[string][]byte{}
	}
	if m.docs[collection] == nil {
		m.docs[collection] = map[string][]byte{}
	}
	m.docs[collection][id] = b
	return err
}

func (m *memoryDocuments) create(_ context.Context, collection, id string, v any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.docs[collection][id]; ok {
		return fmt.Errorf("exists")
	}
	return m.put(collection, id, v)
}

func (m *memoryDocuments) createCapped(_ context.Context, collection, field, value string, limit int, id string, v any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := 0
	for _, b := range m.docs[collection] {
		var fields map[string]any
		if err := json.Unmarshal(b, &fields); err != nil {
			return err
		}
		for name, stored := range fields {
			if strings.EqualFold(name, field) && stored == value {
				held++
			}
		}
	}
	if held >= limit {
		return errFull
	}
	return m.put(collection, id, v)
}

func (m *memoryDocuments) read(collection, id string, v any) error {
	b, ok := m.docs[collection][id]
	if !ok {
		return ErrNotFound
	}
	return json.Unmarshal(b, v)
}

func (m *memoryDocuments) get(_ context.Context, collection, id string, v any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.read(collection, id, v)
}

func (m *memoryDocuments) update(_ context.Context, collection, id string, v any, change func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.read(collection, id, v); err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	return m.put(collection, id, v)
}

func (m *memoryDocuments) remove(_ context.Context, collection, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.docs[collection], id)
	return nil
}

func (m *memoryDocuments) find(_ context.Context, collection, field, value string, each func(func(any) error) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.docs[collection] {
		var fields map[string]any
		if err := json.Unmarshal(b, &fields); err != nil {
			return err
		}
		for name, held := range fields {
			if strings.EqualFold(name, field) && held == value {
				if err := each(func(v any) error { return json.Unmarshal(b, v) }); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// codeHostFake is GitHub as far as the issuer asks it.
type codeHostFake struct {
	mu                sync.Mutex
	permission, role  string
	visibility        string
	revoked, archived bool
	// name is what the repository with ID 42 is called now.
	name                  string
	repositoryID          int
	accessSeconds, issued int
	refreshes             int
	access, refresh       string
}

func (f *codeHostFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch r.URL.Path {
	case "/login/oauth/access_token":
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "refresh_token" {
			// A refresh token is spent once, as GitHub spends it.
			if r.PostForm.Get("refresh_token") != f.refresh || f.revoked {
				writeJSON(w, 200, map[string]any{"error": "bad_refresh_token"})
				return
			}
			f.refreshes++
		} else if r.PostForm.Get("code") != "good" {
			writeJSON(w, 200, map[string]any{"error": "bad_verification_code"})
			return
		}
		f.issued++
		f.access, f.refresh = fmt.Sprintf("gho_%d", f.issued), fmt.Sprintf("ghr_%d", f.issued)
		writeJSON(w, 200, map[string]any{"access_token": f.access, "refresh_token": f.refresh, "expires_in": f.accessSeconds, "token_type": "bearer"})
	case "/user":
		if bearer != f.access || f.revoked {
			fail(w, 401)
			return
		}
		writeJSON(w, 200, map[string]any{"id": 5, "login": "octo-person"})
	case "/repos/Other/Repo/installation":
		writeJSON(w, 200, map[string]any{"id": 7})
	case "/repos/Other/Repo":
		writeJSON(w, 200, map[string]any{"id": 43, "full_name": "Other/Repo", "visibility": f.visibility, "owner": map[string]any{"id": 9}})
	case "/repos/Other/Repo/collaborators/octo-person/permission":
		writeJSON(w, 200, map[string]any{"permission": f.permission, "role_name": f.role})
	case "/repos/Org/Repo/installation":
		writeJSON(w, 200, map[string]any{"id": 7})
	case "/app/installations/7/access_tokens":
		writeJSON(w, 201, map[string]any{"token": "installation"})
	case "/repos/Org/Repo":
		writeJSON(w, 200, map[string]any{"id": f.repositoryID, "full_name": "Org/Repo", "archived": f.archived, "visibility": f.visibility, "owner": map[string]any{"id": 9}})
	case "/repositories/42":
		writeJSON(w, 200, map[string]any{"id": 42, "full_name": f.name, "archived": f.archived, "visibility": f.visibility, "owner": map[string]any{"id": 9}})
	case "/repos/Org/Repo/collaborators/octo-person/permission":
		writeJSON(w, 200, map[string]any{"permission": f.permission, "role_name": f.role})
	default:
		fail(w, 404)
	}
}

type issuerFixture struct {
	t      *testing.T
	h      *Handler
	docs   *memoryDocuments
	github *codeHostFake
	cookie *http.Cookie
}

func newIssuerFixture(t *testing.T) *issuerFixture {
	t.Helper()
	f := &issuerFixture{t: t, docs: &memoryDocuments{}, github: &codeHostFake{permission: "write", role: "write", visibility: "private", name: "Org/Repo", repositoryID: 42, accessSeconds: 8 * 3600}}
	server := httptest.NewServer(f.github)
	t.Cleanup(server.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signing := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	github, err := NewGitHub("1", "client", "secret", signing)
	if err != nil {
		t.Fatal(err)
	}
	client := github.(*githubClient)
	client.api, client.oauth = server.URL, server.URL
	sessionKey := bytes.Repeat([]byte{1}, 32)
	f.h, err = NewHandler(&fakeStore{}, nil, github, sessionKey, "client", map[string]struct{}{"9": {}}, nil, true, true)
	if err != nil {
		t.Fatal(err)
	}
	// A name is not asked about: a GitHub repository is read by its ID.
	public := func(context.Context, string, string) (bool, error) {
		t.Error("asked about a repository by name")
		return false, nil
	}
	if err := f.h.EnableIssuer(signing, sessionKey, f.docs, public); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *issuerFixture) do(method, target, bearer, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, reportsOrigin+target, strings.NewReader(body))
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if method == http.MethodPost && strings.HasPrefix(target, "/auth/device") {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", reportsOrigin)
	}
	if f.cookie != nil {
		r.AddCookie(f.cookie)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if f.cookie = c; c.MaxAge < 0 {
			f.cookie = nil
		}
	}
	return w
}

func (f *issuerFixture) answer(w *httptest.ResponseRecorder, status int) map[string]any {
	f.t.Helper()
	if w.Code != status {
		f.t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

// signIn runs `stoop login` through the browser and returns the CLI's token.
func (f *issuerFixture) signIn() string {
	f.t.Helper()
	started := f.answer(f.do("POST", "/v1/login/start", "", `{"host":"github.com","repository":"github.com/Org/Repo"}`), 200)
	device, code := started["device_code"].(string), started["user_code"].(string)
	poll := fmt.Sprintf(`{"device_code":%q}`, device)
	if f.answer(f.do("POST", "/v1/login/poll", "", poll), 200)["pending"] != true {
		f.t.Fatal("approved before the browser")
	}
	// The link names no request, and offers only to type a code.
	if started["verify_url"] != reportsOrigin+"/auth/device" || len(code) != 9 || code[4] != '-' {
		f.t.Fatalf("verification %v", started)
	}
	if page := f.do("GET", "/auth/device?code="+code, "", ""); page.Code != 200 || !strings.Contains(page.Body.String(), `<input name="code"`) || strings.Contains(page.Body.String(), code) || page.Header().Get("Referrer-Policy") != "same-origin" {
		f.t.Fatalf("entry page %d %s", page.Code, page.Body)
	}
	// Typed any way, the code starts the sign-in.
	sent := f.do("POST", "/auth/device", "", "code="+strings.ToLower(code))
	to, err := url.Parse(sent.Header().Get("Location"))
	if err != nil || sent.Code != 303 || to.Query().Get("redirect_uri") != reportsOrigin+"/auth/callback" {
		f.t.Fatalf("sign-in redirect %d %s", sent.Code, sent.Header().Get("Location"))
	}
	back := f.do("GET", "/auth/callback?code=good&state="+url.QueryEscape(to.Query().Get("state")), "", "")
	if back.Code != 302 || back.Header().Get("Location") != "/auth/device" {
		f.t.Fatalf("callback %d %s", back.Code, back.Header().Get("Location"))
	}
	// Signing in alone approves nothing.
	if f.answer(f.do("POST", "/v1/login/poll", "", poll), 200)["pending"] != true {
		f.t.Fatal("approved by signing in")
	}
	// Consent names the account and the code.
	page := f.do("GET", "/auth/device", "", "").Body.String()
	for _, shown := range []string{"<button>Approve</button>", "<strong>octo-person</strong>", "<strong>github.com/Org/Repo</strong>", "<strong>" + code + "</strong>"} {
		if !strings.Contains(page, shown) {
			f.t.Fatalf("approval page lacks %s: %s", shown, page)
		}
	}
	f.answer(f.do("POST", "/auth/device/approve", "", "code="+code), 200)
	done := f.answer(f.do("POST", "/v1/login/poll", "", poll), 200)
	token, _ := done["token"].(string)
	if !strings.HasPrefix(token, loginPrefix) || done["host"] != "github.com" {
		f.t.Fatalf("login %v", done)
	}
	// The login is handed out once.
	f.answer(f.do("POST", "/v1/login/poll", "", poll), 410)
	return token
}

const (
	exchangeRepository = `{"audience":"https://passes.stoop.build","repository":"github.com/Org/Repo","run":"0b7ad1d5-31b5-4cf1-9d61-3f7a3f0c5b7e"}`
	exchangeToken      = `{"audience":"https://passes.stoop.build"}`
)

// verified checks an issued token the way the pass service does, reading the
// key from the issuer's published key set.
func (f *issuerFixture) verified(answer map[string]any) ciauth.Identity {
	f.t.Helper()
	identity, err := f.verify(`{"stoop":{}}`, answer["token"].(string))
	if err != nil {
		f.t.Fatal(err)
	}
	return identity
}

func (f *issuerFixture) verify(providers, token string) (ciauth.Identity, error) {
	f.t.Helper()
	saved := http.DefaultTransport
	defer func() { http.DefaultTransport = saved }()
	config, err := ciauth.ParseProviders(providers, passAudience)
	if err != nil {
		f.t.Fatal(err)
	}
	verifier, err := ciauth.New(config, oidc.New(passAudience))
	if err != nil {
		f.t.Fatal(err)
	}
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w.Result(), nil
	})
	return verifier.Verify(context.Background(), token)
}

func TestThePassServiceChecksStoopClaims(t *testing.T) {
	f := newIssuerFixture(t)
	const run = "0b7ad1d5-31b5-4cf1-9d61-3f7a3f0c5b7e"
	now := time.Now().Unix()
	signed := func(change func(*identityClaims)) string {
		claims := identityClaims{Issuer: reportsOrigin, Subject: "stoop:42", Audience: passAudience, Issued: now, NotBefore: now, Expires: now + 600, Provider: "gitlab", Tenant: "gitlab:gitlab.com:7", Source: "gitlab.com/group/app", Visibility: "private", OwnerID: "9", Run: run}
		change(&claims)
		token, err := f.h.issuer.sign(claims)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	const providers = `{"stoop":{},"gitlab":{"issuer":"https://gitlab.com"}}`
	if id, err := f.verify(providers, signed(func(*identityClaims) {})); err != nil || id.Provider != ciauth.GitLab || id.Tenant != "gitlab:gitlab.com:7" {
		t.Fatal(id, err)
	}
	if _, err := f.verify(`{}`, signed(func(*identityClaims) {})); err == nil {
		t.Error("accepted while off")
	}
	for name, change := range map[string]func(*identityClaims){
		"another host's tenant":         func(c *identityClaims) { c.Tenant = "gitlab:gitlab.example.com:7" },
		"a GitHub tenant":               func(c *identityClaims) { c.Tenant = "42" },
		"an unreviewed instance":        func(c *identityClaims) { c.Tenant, c.Source = "gitlab:other.example:7", "other.example/group/app" },
		"a source off its host":         func(c *identityClaims) { c.Provider, c.Tenant = "github", "42" },
		"a provider with its own token": func(c *identityClaims) { c.Provider = "circleci" },
		"no visibility":                 func(c *identityClaims) { c.Visibility = "" },
		"an unknown visibility":         func(c *identityClaims) { c.Visibility = "secret" },
		"no run":                        func(c *identityClaims) { c.Run = "1" },
		"another audience":              func(c *identityClaims) { c.Audience = "https://reports.stoop.build/v1/jobs" },
		"a long-lived token":            func(c *identityClaims) { c.Expires = now + 601 },
		"an old token":                  func(c *identityClaims) { c.Issued, c.NotBefore, c.Expires = now-900, now-900, now-300 },
	} {
		if _, err := f.verify(providers, signed(change)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoginSharesTheRepositorysTenant(t *testing.T) {
	f := newIssuerFixture(t)
	login := f.signIn()
	id := f.verified(f.answer(f.do("POST", "/v1/exchange", login, exchangeRepository), 200))
	// The tenant and source are what GitHub Actions' own token gives, so a
	// laptop's passes and CI's are the same project's.
	if id.Provider != ciauth.GitHub || id.Tenant != "42" || id.Source != "github.com/Org/Repo" || id.Repository != "Org/Repo" || id.OwnerID != "9" || id.Visibility != "private" || !id.Trusted || id.RunID != "0b7ad1d5-31b5-4cf1-9d61-3f7a3f0c5b7e" || id.RunAttempt != 1 {
		t.Fatalf("identity %+v", id)
	}
	for name, body := range map[string]string{
		"another repository": `{"audience":"https://passes.stoop.build","repository":"github.com/Other/Repo"}`,
		"another host":       `{"audience":"https://passes.stoop.build","repository":"gitlab.com/Org/Repo"}`,
		"another audience":   `{"audience":"https://reports.stoop.build/v1/jobs","repository":"github.com/Org/Repo"}`,
	} {
		if w := f.do("POST", "/v1/exchange", login, body); w.Code != 403 && w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestLoginCannotAuthorizeOtherRepositoriesOrLegacyUnscopedGrants(t *testing.T) {
	f := newIssuerFixture(t)
	f.github.permission, f.github.role = "admin", "admin"
	token := f.signIn()
	other := `{"repository":"github.com/Other/Repo"}`
	if got := f.answer(f.do("POST", "/v1/tokens", token, other), 403)["refusal"]; got != "repository" {
		t.Fatal(got)
	}
	if got := f.answer(f.do("POST", "/v1/exchange", token, `{"audience":"https://passes.stoop.build","repository":"github.com/Other/Repo"}`), 403)["refusal"]; got != "repository" {
		t.Fatal(got)
	}
	// A new repository at the consented path is not the same grant.
	f.github.repositoryID = 44
	if got := f.answer(f.do("POST", "/v1/exchange", token, exchangeRepository), 403)["refusal"]; got != "repository" {
		t.Fatal(got)
	}
	f.github.repositoryID = 42
	// Existing unscoped credentials never inherit broader rights.
	var old login
	if err := f.docs.update(context.Background(), loginDocs, secretHash(token), &old, func() error { old.Repository = ""; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := f.answer(f.do("POST", "/v1/exchange", token, exchangeRepository), 403)["refusal"]; got != "repository" {
		t.Fatal(got)
	}
}

func TestAUserWithoutPushAccessIsRefused(t *testing.T) {
	f := newIssuerFixture(t)
	login := f.signIn()
	f.answer(f.do("POST", "/v1/exchange", login, exchangeRepository), 200)
	// Push access is asked for at every exchange, so taking it away counts.
	for _, permission := range []string{"read", "none"} {
		f.github.permission, f.github.role = permission, permission
		if got := f.answer(f.do("POST", "/v1/exchange", login, exchangeRepository), 403)["refusal"]; got != "push" {
			t.Fatalf("%s: %v", permission, got)
		}
	}
	// Pushing is not enough to hand the repository a standing token.
	f.github.permission, f.github.role = "write", "write"
	if got := f.answer(f.do("POST", "/v1/tokens", login, `{"repository":"github.com/Org/Repo"}`), 403)["refusal"]; got != "maintain" {
		t.Fatal(got)
	}
	f.github.revoked = true
	f.answer(f.do("POST", "/v1/exchange", login, exchangeRepository), 401)
}

func TestProjectTokensExchangeUntilRevoked(t *testing.T) {
	f := newIssuerFixture(t)
	f.github.permission, f.github.role = "write", "maintain"
	login := f.signIn()
	created := f.answer(f.do("POST", "/v1/tokens", login, `{"repository":"github.com/Org/Repo","name":"jenkins"}`), 200)
	token, id := created["token"].(string), created["id"].(string)
	if !strings.HasPrefix(token, tokenPrefix) {
		t.Fatal(token)
	}
	f.docs.mu.Lock()
	for _, collection := range f.docs.docs {
		for key, doc := range collection {
			if strings.Contains(key+string(doc), token) || strings.Contains(key+string(doc), login) || strings.Contains(string(doc), "gho_") || strings.Contains(string(doc), "ghr_") {
				t.Errorf("a credential is stored readable: %s", doc)
			}
		}
	}
	f.docs.mu.Unlock()
	listed := f.answer(f.do("POST", "/v1/tokens/list", login, `{"repository":"github.com/Org/Repo"}`), 200)["tokens"].([]any)
	if len(listed) != 1 || listed[0].(map[string]any)["name"] != "jenkins" || listed[0].(map[string]any)["id"] != id {
		t.Fatal(listed)
	}
	identity := f.verified(f.answer(f.do("POST", "/v1/exchange", token, exchangeToken), 200))
	if identity.Tenant != "42" || identity.Source != "github.com/Org/Repo" || identity.Visibility != "private" || !identity.Trusted {
		t.Fatalf("identity %+v", identity)
	}
	// Visibility is the repository's now, not when the token was made.
	f.github.visibility = "public"
	if identity = f.verified(f.answer(f.do("POST", "/v1/exchange", token, exchangeToken), 200)); identity.Visibility != "public" {
		t.Fatal(identity.Visibility)
	}
	// A project token manages nothing.
	f.answer(f.do("POST", "/v1/tokens/list", token, `{"repository":"github.com/Org/Repo"}`), 401)
	f.answer(f.do("POST", "/v1/tokens/revoke", login, fmt.Sprintf(`{"repository":"github.com/Org/Repo","id":%q}`, id)), 204)
	if got := f.answer(f.do("POST", "/v1/exchange", token, exchangeToken), 401)["refusal"]; got != "token" {
		t.Fatal(got)
	}
}

func TestLoginRenewsAnExpiringSignInAndLogsOut(t *testing.T) {
	f := newIssuerFixture(t)
	f.github.accessSeconds = 60
	login := f.signIn()
	// Each renewal spends the refresh token, so the new one must be kept.
	for want := 1; want <= 2; want++ {
		f.answer(f.do("POST", "/v1/exchange", login, exchangeRepository), 200)
		if f.github.refreshes != want {
			t.Fatalf("refreshes %d, want %d", f.github.refreshes, want)
		}
	}
	f.answer(f.do("POST", "/v1/logout", login, ""), 204)
	f.answer(f.do("POST", "/v1/exchange", login, exchangeRepository), 401)
}

func TestOnlyATypedCodeStartsASignInAndOnlyThatBrowserApproves(t *testing.T) {
	f := newIssuerFixture(t)
	code := f.answer(f.do("POST", "/v1/login/start", "", `{"host":"github.com","repository":"github.com/Org/Repo"}`), 200)["user_code"].(string)
	// No link starts a sign-in, and no other site's form does.
	f.answer(f.do("GET", "/auth/device/login?code="+code, "", ""), 404)
	forged := httptest.NewRequest("POST", reportsOrigin+"/auth/device", strings.NewReader("code="+code))
	forged.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	forged.Header.Set("Origin", "https://elsewhere.example")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, forged)
	if w.Code != 403 || w.Header().Get("Location") != "" {
		t.Fatalf("another site's form: %d", w.Code)
	}
	// No sign-in, no approval.
	f.answer(f.do("POST", "/auth/device/approve", "", "code="+code), 403)
	f.h.issuer.now = func() time.Time { return time.Now().Add(requestTTL + time.Second) }
	f.answer(f.do("POST", "/auth/device", "", "code="+code), 404)
	f.answer(f.do("POST", "/v1/login/start", "", `{"host":"gitlab.com","repository":"gitlab.com/group/app"}`), 404)
}

func TestAnArchivedOrMovedRepositoryGetsNoIdentity(t *testing.T) {
	f := newIssuerFixture(t)
	f.github.permission, f.github.role = "admin", "admin"
	login := f.signIn()
	const repository = `{"repository":"github.com/Org/Repo"}`
	created := f.answer(f.do("POST", "/v1/tokens", login, repository), 200)
	token := created["token"].(string)
	refused := func(bearer, body, want string) {
		t.Helper()
		if got := f.answer(f.do("POST", "/v1/exchange", bearer, body), 403)["refusal"]; got != want {
			t.Fatalf("refusal %v, want %s", got, want)
		}
	}
	// Another repository under the old name says nothing about this one.
	f.github.name, f.github.visibility = "Org/Renamed", "public"
	refused(token, exchangeToken, "moved")
	f.github.name, f.github.archived = "Org/Repo", true
	refused(token, exchangeToken, "archived")
	refused(login, exchangeRepository, "archived")
	if got := f.answer(f.do("POST", "/v1/tokens", login, repository), 403)["refusal"]; got != "archived" {
		t.Fatal(got)
	}
	// Its maintainers can still retire what it holds.
	f.answer(f.do("POST", "/v1/tokens/list", login, repository), 200)
	f.answer(f.do("POST", "/v1/tokens/revoke", login, fmt.Sprintf(`{"repository":"github.com/Org/Repo","id":%q}`, created["id"])), 204)
}

func TestAProjectHoldsNoMoreTokensThanItMay(t *testing.T) {
	f := newIssuerFixture(t)
	f.github.permission, f.github.role = "admin", "admin"
	login := f.signIn()
	var made sync.WaitGroup
	for range maxProjectTokens + 10 {
		made.Add(1)
		go func() {
			defer made.Done()
			r := httptest.NewRequest("POST", reportsOrigin+"/v1/tokens", strings.NewReader(`{"repository":"github.com/Org/Repo"}`))
			r.Header.Set("Authorization", "Bearer "+login)
			f.h.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	made.Wait()
	f.docs.mu.Lock()
	defer f.docs.mu.Unlock()
	if held := len(f.docs.docs[tokenDocs]); held != maxProjectTokens {
		t.Fatalf("%d tokens held", held)
	}
}

// Requests from anyone must not fill the tables that known callers and report
// publishing are counted in.
func TestUnknownCallersAreCountedByRouteAlone(t *testing.T) {
	f := newIssuerFixture(t)
	for n := range 200 {
		f.do("POST", "/v1/login/poll", "", fmt.Sprintf(`{"device_code":"BCDFGH%02d.x"}`, n))
		f.do("POST", "/v1/exchange", fmt.Sprintf("%sunknown%d", tokenPrefix, n), exchangeToken)
		f.do("POST", "/v1/tokens", fmt.Sprintf("%sunknown%d", loginPrefix, n), `{"repository":"github.com/Org/Repo"}`)
	}
	if len(f.h.issuer.limits) != 3 || len(f.h.limits) != 0 {
		t.Fatalf("issuer %d, reports %d", len(f.h.issuer.limits), len(f.h.limits))
	}
	full := map[string]window{}
	for n := range 10001 {
		full[fmt.Sprint(n)] = window{start: time.Now()}
	}
	if !permitIn(&full, "7", 5) || permitIn(&full, "new", 5) {
		t.Fatal("a full table must serve the keys it holds and no others")
	}
}

func TestTheIssuerIsOffUntilEnabled(t *testing.T) {
	h, _, _, _ := reportFixture(t, map[string]struct{}{"2": {}}, nil)
	for _, target := range []string{"/.well-known/jwks.json", "/v1/exchange", "/v1/login/start", "/auth/device"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", reportsOrigin+target, strings.NewReader("{}")))
		if w.Code != 404 {
			t.Errorf("%s: %d %s", target, w.Code, io.NopCloser(w.Body))
		}
	}
}
