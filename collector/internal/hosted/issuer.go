package hosted

// Stoop's own identity, for CI without OIDC and for laptops. Reports trades a
// project token or a login for a ten-minute token that the pass service
// verifies like any CI provider's.

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/publicrepo"
)

const (
	passAudience = "https://passes.stoop.build"
	loginPrefix  = "stoop_lt1_"
	tokenPrefix  = "stoop_pt1_"
	// A login that goes unused for this long is dropped.
	loginTTL   = 180 * 24 * time.Hour
	requestTTL = 10 * time.Minute

	requestDocs = "login_requests"
	loginDocs   = "logins"
	tokenDocs   = "project_tokens"

	// A project holds at most this many tokens.
	maxProjectTokens = 50

	// Requests a minute one instance takes before knowing who sends them, per
	// route. Starting a sign-in writes a record, so it has the least.
	startsPerMinute   = 600
	requestsPerMinute = 6000
)

var (
	errNotInstalled = errors.New("the Stoop App is not installed on this repository")
	errFull         = errors.New("the project has as many tokens as it may")
	errArchived     = errors.New("the repository is archived")
	errMoved        = errors.New("the repository was renamed or transferred")
)

type loginRequest struct {
	Host       string `firestore:"host"`
	Repository string `firestore:"repository"`
	Tenant     string `firestore:"tenant,omitempty"`
	Source     string `firestore:"source,omitempty"`
	// Secret is the hash of the half of the device code only the CLI holds.
	Secret string `firestore:"secret"`
	// Account is the name of the user who signed in, shown before consent.
	Account string `firestore:"account,omitempty"`
	// Browser names the browser that signed in, which alone may approve.
	Browser      string    `firestore:"browser,omitempty"`
	User         string    `firestore:"user,omitempty"`
	Access       string    `firestore:"access,omitempty"`
	Refresh      string    `firestore:"refresh,omitempty"`
	AccessExpiry int64     `firestore:"access_expiry,omitempty"`
	Approved     bool      `firestore:"approved,omitempty"`
	Taken        bool      `firestore:"taken,omitempty"`
	ExpireAt     time.Time `firestore:"expire_at"`
}

type login struct {
	Host       string `firestore:"host"`
	User       string `firestore:"user"`
	Repository string `firestore:"repository"`
	Tenant     string `firestore:"tenant"`
	Source     string `firestore:"source"`
	// The code host's tokens, sealed with a key derived from the session key.
	Access        string    `firestore:"access"`
	Refresh       string    `firestore:"refresh"`
	AccessExpiry  int64     `firestore:"access_expiry"`
	RenewingUntil int64     `firestore:"renewing_until"`
	ExpireAt      time.Time `firestore:"expire_at"`
}

type projectToken struct {
	// Key is the document's name, the token's hash. ID is its start.
	Key       string    `firestore:"key"`
	ID        string    `firestore:"id"`
	Tenant    string    `firestore:"tenant"`
	Host      string    `firestore:"host"`
	Source    string    `firestore:"source"`
	OwnerID   string    `firestore:"owner_id"`
	Name      string    `firestore:"name"`
	CreatedBy string    `firestore:"created_by"`
	Created   time.Time `firestore:"created"`
}

type issuer struct {
	key    *rsa.PrivateKey
	kid    string
	keys   []byte // The published JWKS.
	box    cipher.AEAD
	docs   Documents
	hosts  map[string]codeHost
	public publicrepo.Check
	now    func() time.Time
	// The issuer counts apart from reports, so neither can crowd out the other.
	mu     sync.Mutex
	limits map[string]window
}

// permit allows limit requests a minute under one key. Keys are route names
// until a caller is known.
func (i *issuer) permit(id string, limit int) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return permitIn(&i.limits, id, limit)
}

// EnableIssuer turns on project tokens and `stoop login`. It signs with an
// RSA key, offers sign-in at every code host the handler is configured for,
// and must follow EnableProviders.
func (h *Handler) EnableIssuer(signingKey string, sessionKey []byte, docs Documents, public publicrepo.Check) error {
	invalid := errors.New("invalid issuer configuration")
	block, _ := pem.Decode([]byte(signingKey))
	if block == nil || docs == nil || public == nil || len(sessionKey) != 32 {
		return invalid
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = k.(*rsa.PrivateKey)
	}
	if key == nil || key.Validate() != nil || key.N.BitLen() < 2048 || key.E != 65537 {
		return invalid
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return invalid
	}
	sum := sha256.Sum256(der)
	kid := base64.RawURLEncoding.EncodeToString(sum[:16])
	enc := base64.RawURLEncoding
	keys, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
		"n": enc.EncodeToString(key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		return invalid
	}
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte("stoop login refresh v1"))
	sealer, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return invalid
	}
	box, err := cipher.NewGCM(sealer)
	if err != nil {
		return invalid
	}
	hosts := map[string]codeHost{}
	if g, ok := h.GitHub.(*githubClient); ok {
		hosts["github.com"] = githubCodeHost{g}
	}
	if p := h.providers; p != nil {
		if g, ok := p.gitlab.(*gitlabClient); ok {
			for host, client := range p.GitLab {
				hosts[host] = gitlabCodeHost{g, host, client}
			}
		}
		if b, ok := p.bitbucket.(*bitbucketClient); ok && p.BitbucketClientID != "" {
			hosts["bitbucket.org"] = bitbucketCodeHost{b}
		}
	}
	h.issuer = &issuer{key: key, kid: kid, keys: keys, box: box, docs: docs, hosts: hosts, public: public, now: time.Now}
	return nil
}

// serveIssuer answers the issuer's own routes and reports whether it did.
func (h *Handler) serveIssuer(w http.ResponseWriter, r *http.Request) bool {
	i := h.issuer
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		if get {
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer": reportsOrigin, "jwks_uri": reportsOrigin + "/.well-known/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"subject_types_supported":               []string{"public"}, "response_types_supported": []string{"id_token"},
			})
			return true
		}
	case "/.well-known/jwks.json":
		if get {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(i.keys)
			return true
		}
	case "/v1/login/start":
		if post {
			h.loginStart(w, r)
			return true
		}
	case "/v1/login/poll":
		if post {
			h.loginPoll(w, r)
			return true
		}
	case "/v1/logout":
		if post {
			h.loginDrop(w, r)
			return true
		}
	case "/v1/exchange":
		if post {
			h.exchange(w, r)
			return true
		}
	case "/v1/tokens", "/v1/tokens/list", "/v1/tokens/revoke":
		if post {
			h.manageTokens(w, r)
			return true
		}
	case "/auth/device":
		if get {
			h.devicePage(w, r)
			return true
		}
		if post {
			h.deviceEnter(w, r)
			return true
		}
	case "/auth/device/approve":
		if post {
			h.deviceApprove(w, r)
			return true
		}
	default:
		return false
	}
	fail(w, http.StatusNotFound)
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readJSON reads one small object with no unknown fields.
func readJSON(r *http.Request, v any) bool {
	d := json.NewDecoder(io.LimitReader(r.Body, 4097))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return false
	}
	_, err := d.Token()
	return errors.Is(err, io.EOF)
}

func secretHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// credential reads a bearer credential with one of the given prefixes.
func credential(r *http.Request, prefixes ...string) (string, string) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", ""
	}
	value, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || len(value) > 128 {
		return "", ""
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return value, prefix
		}
	}
	return "", ""
}

func (i *issuer) seal(value string) (string, error) {
	nonce := make([]byte, i.box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(i.box.Seal(nonce, nonce, []byte(value), nil)), nil
}

func (i *issuer) open(value string) (string, error) {
	b, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(b) < i.box.NonceSize() {
		return "", errUnauthorized
	}
	b, err = i.box.Open(nil, b[:i.box.NonceSize()], b[i.box.NonceSize():], nil)
	if err != nil {
		return "", errUnauthorized
	}
	return string(b), nil
}

// hostFailure answers for a code host or datastore error.
func hostFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUnauthorized):
		refuseReport(w, http.StatusUnauthorized, "login")
	case errors.Is(err, errNotInstalled):
		refuseReport(w, http.StatusForbidden, "installation")
	case errors.Is(err, errArchived):
		refuseReport(w, http.StatusForbidden, "archived")
	case errors.Is(err, errMoved):
		refuseReport(w, http.StatusForbidden, "moved")
	case errors.Is(err, errDenied) || errors.Is(err, errGitHubNotFound):
		refuseReport(w, http.StatusForbidden, "repository")
	default:
		fail(w, http.StatusServiceUnavailable)
	}
}

const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

func newUserCode() (string, error) {
	var code [8]byte
	for n := range code {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(userCodeAlphabet))))
		if err != nil {
			return "", err
		}
		code[n] = userCodeAlphabet[index.Int64()]
	}
	return string(code[:]), nil
}

// shownCode is the code as people read and type it.
func shownCode(code string) string { return code[:4] + "-" + code[4:] }

// typedCode reads a code back however it was typed.
func typedCode(typed string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(typed))
}

func validUserCode(code string) bool {
	return len(code) == 8 && strings.Trim(code, userCodeAlphabet) == ""
}

func (i *issuer) request(ctx context.Context, code string) (loginRequest, error) {
	var req loginRequest
	if !validUserCode(code) {
		return req, ErrNotFound
	}
	if err := i.docs.get(ctx, requestDocs, code, &req); err != nil {
		return req, err
	}
	if !req.ExpireAt.After(i.now()) || req.Taken {
		return req, ErrNotFound
	}
	return req, nil
}

func (h *Handler) loginStart(w http.ResponseWriter, r *http.Request) {
	i := h.issuer
	var body struct {
		Host       string `json:"host"`
		Repository string `json:"repository"`
	}
	if !readJSON(r, &body) {
		fail(w, http.StatusBadRequest)
		return
	}
	name, path, ok := strings.Cut(body.Repository, "/")
	if !ok || name != body.Host || !validProjectPath(path) {
		fail(w, http.StatusBadRequest)
		return
	}
	if i.hosts[body.Host] == nil {
		refuseReport(w, http.StatusNotFound, "host")
		return
	}
	if !i.permit("start", startsPerMinute) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	code, err := newUserCode()
	var secret string
	if err == nil {
		secret, err = randomValue(32)
	}
	if err == nil {
		err = i.docs.create(r.Context(), requestDocs, code, loginRequest{Host: body.Host, Repository: body.Repository, Secret: secretHash(secret), ExpireAt: i.now().Add(requestTTL)})
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		// The link carries no code: whoever approves must type the one their
		// own terminal shows.
		"device_code": code + "." + secret, "user_code": shownCode(code),
		"verify_url": reportsOrigin + "/auth/device",
		"interval":   5, "expires_in": int(requestTTL / time.Second),
	})
}

// loginPoll hands the login to the CLI once, after the browser approved it.
func (h *Handler) loginPoll(w http.ResponseWriter, r *http.Request) {
	i, ctx := h.issuer, r.Context()
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	if !readJSON(r, &body) {
		fail(w, http.StatusBadRequest)
		return
	}
	code, secret, _ := strings.Cut(body.DeviceCode, ".")
	if !i.permit("poll", requestsPerMinute) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	req, err := i.request(ctx, code)
	if errors.Is(err, ErrNotFound) || err == nil && subtle.ConstantTimeCompare([]byte(req.Secret), []byte(secretHash(secret))) != 1 {
		refuseReport(w, http.StatusGone, "expired")
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	// Only the holder of the whole device code spends its allowance.
	if !i.permit("poll:"+code, 30) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	if !req.Approved {
		writeJSON(w, http.StatusOK, map[string]any{"pending": true})
		return
	}
	err = i.docs.update(ctx, requestDocs, code, &req, func() error {
		if req.Taken || !req.Approved {
			return ErrNotFound
		}
		req.Taken = true
		return nil
	})
	var token string
	if err == nil {
		token, err = randomValue(32)
		token = loginPrefix + token
	}
	if err == nil {
		err = i.docs.create(ctx, loginDocs, secretHash(token), login{Host: req.Host, User: req.User, Repository: req.Repository, Tenant: req.Tenant, Source: req.Source, Access: req.Access, Refresh: req.Refresh, AccessExpiry: req.AccessExpiry, ExpireAt: i.now().Add(loginTTL)})
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	_ = i.docs.remove(ctx, requestDocs, code)
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "host": req.Host})
}

func (h *Handler) loginDrop(w http.ResponseWriter, r *http.Request) {
	token, _ := credential(r, loginPrefix)
	if token == "" {
		refuseReport(w, http.StatusUnauthorized, "login")
		return
	}
	if !h.issuer.permit("logout", requestsPerMinute) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	if h.issuer.docs.remove(r.Context(), loginDocs, secretHash(token)) != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var devicePages = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Stoop login</title></head><body>
{{if .Done}}<h1>Approved</h1><p>Return to your terminal. You can close this page.</p>
{{else if .Account}}<h1>Approve stoop login</h1>
<p>You are signing in to {{.Host}} as <strong>{{.Account}}</strong> for <strong>{{.Repository}}</strong>, for the computer showing the code <strong>{{.Code}}</strong>.</p>
<p>Approving lets it share passes and, if you are a maintainer, manage project tokens for this repository. Continue only if you just ran <code>stoop login</code> yourself.</p>
<form method="post" action="/auth/device/approve"><input type="hidden" name="code" value="{{.Code}}"><button>Approve</button></form>
{{else}}<h1>Sign in with stoop login</h1>
<p>Type the code your terminal shows. Never enter a code someone sent you.</p>
{{if .Unknown}}<p>That code is not waiting for approval. Run <code>stoop login</code> again.</p>{{end}}
<form method="post" action="/auth/device"><input name="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required><button>Continue</button></form>{{end}}
</body></html>
`))

type devicePageData struct {
	Code, Host, Account, Repository string
	Unknown, Done                   bool
}

func renderDevice(w http.ResponseWriter, status int, data devicePageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The forms here must send their origin, which "no-referrer" suppresses.
	// No URL of theirs holds anything private.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	_ = devicePages.Execute(w, data)
}

// devicePage asks for a code, or, in the browser that typed one and signed in,
// asks for approval. It reads nothing from its URL.
func (h *Handler) devicePage(w http.ResponseWriter, r *http.Request) {
	cookie, err := h.Sessions.read(r, "approve")
	if err != nil {
		renderDevice(w, http.StatusOK, devicePageData{})
		return
	}
	req, err := h.issuer.request(r.Context(), cookie.Device)
	if errors.Is(err, ErrNotFound) || err == nil && (req.Approved || req.Browser == "" || req.Browser != cookie.Nonce) {
		renderDevice(w, http.StatusOK, devicePageData{})
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	renderDevice(w, http.StatusOK, devicePageData{Code: shownCode(cookie.Device), Host: req.Host, Account: req.Account, Repository: req.Repository})
}

// ownForm reports whether a POST came from this site's own page, and bounds it.
func ownForm(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != reportsOrigin {
		fail(w, http.StatusForbidden)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	return true
}

// deviceEnter starts the code host's sign-in for the request whose code was
// typed into this site's form. No link can start it.
func (h *Handler) deviceEnter(w http.ResponseWriter, r *http.Request) {
	i := h.issuer
	if !ownForm(w, r) {
		return
	}
	if !i.permit("enter", requestsPerMinute) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	code := typedCode(r.PostFormValue("code"))
	req, err := i.request(r.Context(), code)
	if errors.Is(err, ErrNotFound) || err == nil && req.Approved {
		renderDevice(w, http.StatusNotFound, devicePageData{Unknown: true})
		return
	}
	host := i.hosts[req.Host]
	if err != nil || host == nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	state := sessionData{Device: code}
	if provider := host.provider(); provider != ciauth.GitHub {
		state.Provider = string(provider)
	}
	if host.provider() == ciauth.GitLab {
		state.Host = req.Host
	}
	nonce, challenge, ok := h.startLogin(w, r, state)
	if !ok {
		return
	}
	http.Redirect(w, r, host.authorize(nonce, challenge), http.StatusSeeOther)
}

// deviceSigned keeps the sign-in with its request until the browser approves.
func (h *Handler) deviceSigned(w http.ResponseWriter, r *http.Request, state sessionData, code string) {
	i, ctx := h.issuer, r.Context()
	if i == nil {
		fail(w, http.StatusBadRequest)
		return
	}
	req, err := i.request(ctx, state.Device)
	if errors.Is(err, ErrNotFound) {
		fail(w, http.StatusNotFound)
		return
	}
	host := i.hosts[req.Host]
	if err != nil || host == nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	// The state names the provider and instance that signed the reader in.
	if string(host.provider()) != state.Provider && !(host.provider() == ciauth.GitHub && state.Provider == "") || host.provider() == ciauth.GitLab && state.Host != req.Host {
		fail(w, http.StatusBadRequest)
		return
	}
	account, err := host.grant(ctx, code, state.Verifier)
	if err != nil {
		fail(w, http.StatusForbidden)
		return
	}
	_, path, _ := strings.Cut(req.Repository, "/")
	repo, err := host.repository(ctx, account.access, account.user, path)
	if err != nil {
		hostFailure(w, err)
		return
	}
	if !repo.Push || repo.Archived {
		refuseReport(w, http.StatusForbidden, "push")
		return
	}
	access, err := i.seal(account.access)
	var refresh, browser string
	if err == nil {
		refresh, err = i.seal(account.refresh)
	}
	if err == nil {
		browser, err = randomValue(16)
	}
	if err == nil {
		err = i.docs.update(ctx, requestDocs, state.Device, &req, func() error {
			if req.Approved {
				return ErrNotFound
			}
			if req.Taken || !req.ExpireAt.After(i.now()) {
				return ErrNotFound
			}
			req.Tenant, req.Source = repo.Tenant, repo.Source
			req.Browser, req.User, req.Account, req.Access, req.Refresh, req.AccessExpiry = browser, account.user, account.name, access, refresh, account.expiry.Unix()
			return nil
		})
	}
	if err == nil {
		err = h.Sessions.set(w, sessionData{Kind: "approve", Device: state.Device, Nonce: browser, Expiry: req.ExpireAt.Unix()})
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/auth/device", http.StatusFound)
}

func (h *Handler) deviceApprove(w http.ResponseWriter, r *http.Request) {
	if !ownForm(w, r) {
		return
	}
	code := typedCode(r.PostFormValue("code"))
	cookie, err := h.Sessions.read(r, "approve")
	if err != nil || cookie.Device != code || !validUserCode(code) {
		fail(w, http.StatusForbidden)
		return
	}
	var req loginRequest
	err = h.issuer.docs.update(r.Context(), requestDocs, code, &req, func() error {
		if req.Taken || req.Browser == "" || req.Browser != cookie.Nonce || !req.ExpireAt.After(h.issuer.now()) {
			return ErrNotFound
		}
		req.Approved = true
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	clearSession(w)
	renderDevice(w, http.StatusOK, devicePageData{Done: true})
}

// access returns the login's code host token, renewing it when it is about to
// expire. Renewal is leased, since a code host spends a refresh token once.
func (i *issuer) access(ctx context.Context, id string, l login, host codeHost) (string, error) {
	now := i.now()
	fresh := func(l login) bool { return l.AccessExpiry > now.Add(5*time.Minute).Unix() }
	if fresh(l) {
		return i.open(l.Access)
	}
	mine := false
	if err := i.docs.update(ctx, loginDocs, id, &l, func() error {
		if mine = !fresh(l) && l.RenewingUntil <= now.Unix(); mine {
			l.RenewingUntil = now.Add(15 * time.Second).Unix()
		}
		return nil
	}); err != nil {
		return "", err
	}
	if fresh(l) {
		return i.open(l.Access)
	}
	if !mine {
		return "", errGitHubTransient
	}
	refresh, err := i.open(l.Refresh)
	if err != nil {
		return "", err
	}
	account, renewErr := host.renew(ctx, refresh)
	var access, rotated string
	if renewErr == nil {
		if access, err = i.seal(account.access); err != nil {
			return "", err
		}
		if account.refresh != "" {
			if rotated, err = i.seal(account.refresh); err != nil {
				return "", err
			}
		}
	}
	if err := i.docs.update(ctx, loginDocs, id, &l, func() error {
		l.RenewingUntil = 0
		if renewErr == nil {
			l.Access, l.AccessExpiry, l.ExpireAt = access, account.expiry.Unix(), now.Add(loginTTL)
			if rotated != "" {
				l.Refresh = rotated
			}
		}
		return nil
	}); err != nil {
		return "", err
	}
	return account.access, renewErr
}

// loginRepository asks the code host, now, what the login's user may do with
// the repository named host/path. It answers the request itself when it can't.
func (h *Handler) loginRepository(w http.ResponseWriter, r *http.Request, token, repository string) (login, repoAccess, bool) {
	i, ctx := h.issuer, r.Context()
	var l login
	id := secretHash(token)
	err := i.docs.get(ctx, loginDocs, id, &l)
	if errors.Is(err, ErrNotFound) || err == nil && !l.ExpireAt.After(i.now()) {
		refuseReport(w, http.StatusUnauthorized, "login")
		return l, repoAccess{}, false
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return l, repoAccess{}, false
	}
	if !i.permit("login:"+id, 120) {
		fail(w, http.StatusTooManyRequests)
		return l, repoAccess{}, false
	}
	if l.Repository == "" || l.Tenant == "" || l.Source == "" || repository != l.Repository {
		refuseReport(w, http.StatusForbidden, "repository")
		return l, repoAccess{}, false
	}
	name, path, _ := strings.Cut(repository, "/")
	host := i.hosts[l.Host]
	if host == nil || !strings.EqualFold(name, l.Host) {
		refuseReport(w, http.StatusForbidden, "host")
		return l, repoAccess{}, false
	}
	if !validProjectPath(path) {
		refuseReport(w, http.StatusForbidden, "repository")
		return l, repoAccess{}, false
	}
	access, err := i.access(ctx, id, l, host)
	var repo repoAccess
	if err == nil {
		repo, err = host.repository(ctx, access, l.User, path)
	}
	if err != nil {
		hostFailure(w, err)
		return l, repoAccess{}, false
	}
	if repo.Tenant != l.Tenant || repo.Source != l.Source {
		refuseReport(w, http.StatusForbidden, "repository")
		return l, repoAccess{}, false
	}
	return l, repo, true
}

type identityClaims struct {
	Issuer     string `json:"iss"`
	Subject    string `json:"sub"`
	Audience   string `json:"aud"`
	Issued     int64  `json:"iat"`
	NotBefore  int64  `json:"nbf"`
	Expires    int64  `json:"exp"`
	Provider   string `json:"provider"`
	Tenant     string `json:"tenant"`
	Source     string `json:"source"`
	Visibility string `json:"visibility"`
	OwnerID    string `json:"owner_id"`
	Run        string `json:"run_id"`
}

// exchange trades a project token or a login for a short identity token.
func (h *Handler) exchange(w http.ResponseWriter, r *http.Request) {
	i, ctx := h.issuer, r.Context()
	var body struct {
		Audience   string `json:"audience"`
		Repository string `json:"repository"`
		// Run names the job, so its renewed tokens stay one run.
		Run string `json:"run"`
	}
	token, prefix := credential(r, tokenPrefix, loginPrefix)
	if token == "" {
		refuseReport(w, http.StatusUnauthorized, "login")
		return
	}
	if !readJSON(r, &body) || body.Audience != passAudience || body.Run != "" && !uuidPattern.MatchString(body.Run) {
		fail(w, http.StatusBadRequest)
		return
	}
	if !i.permit("exchange", requestsPerMinute) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	claims := identityClaims{Issuer: reportsOrigin, Audience: body.Audience, Run: body.Run}
	if prefix == loginPrefix {
		_, repo, ok := h.loginRepository(w, r, token, body.Repository)
		if !ok {
			return
		}
		if repo.Archived {
			hostFailure(w, errArchived)
			return
		}
		if !repo.Push {
			refuseReport(w, http.StatusForbidden, "push")
			return
		}
		claims.Tenant, claims.Source, claims.Visibility, claims.OwnerID = repo.Tenant, repo.Source, repo.Visibility, repo.OwnerID
		name, _, _ := strings.Cut(repo.Source, "/")
		claims.Provider = string(i.hosts[strings.ToLower(name)].provider())
	} else {
		var stored projectToken
		err := i.docs.get(ctx, tokenDocs, secretHash(token), &stored)
		if errors.Is(err, ErrNotFound) {
			refuseReport(w, http.StatusUnauthorized, "token")
			return
		}
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if !i.permit("token:"+stored.Key, 120) {
			fail(w, http.StatusTooManyRequests)
			return
		}
		host := i.hosts[stored.Host]
		if host == nil {
			refuseReport(w, http.StatusForbidden, "host")
			return
		}
		// The repository is asked about now: one since made private, archived
		// or moved must not keep being treated as it was.
		public, err := host.project(ctx, i.public, stored)
		if err != nil {
			hostFailure(w, err)
			return
		}
		claims.Tenant, claims.Source, claims.OwnerID, claims.Visibility = stored.Tenant, stored.Source, stored.OwnerID, "private"
		if public {
			claims.Visibility = "public"
		}
		claims.Provider = string(host.provider())
	}
	if claims.Run == "" {
		var err error
		if claims.Run, err = newUUID(); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	now := i.now().Unix()
	claims.Subject, claims.Issued, claims.NotBefore, claims.Expires = "stoop:"+claims.Tenant, now, now, now+600
	signed, err := i.sign(claims)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": signed, "expires_in": 600})
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint16(b[4:6]), binary.BigEndian.Uint16(b[6:8]), binary.BigEndian.Uint16(b[8:10]), b[10:]), nil
}

func (i *issuer) sign(claims identityClaims) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": i.kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(signature), nil
}

type tokenSummary struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created string `json:"created"`
}

func (i *issuer) tokens(ctx context.Context, tenant string) ([]projectToken, error) {
	var out []projectToken
	err := i.docs.find(ctx, tokenDocs, "tenant", tenant, func(decode func(any) error) error {
		var t projectToken
		if err := decode(&t); err != nil {
			return err
		}
		out = append(out, t)
		return nil
	})
	slices.SortFunc(out, func(a, b projectToken) int { return a.Created.Compare(b.Created) })
	return out, err
}

// manageTokens creates, lists and revokes a project's tokens for a signed-in
// maintainer of its repository.
func (h *Handler) manageTokens(w http.ResponseWriter, r *http.Request) {
	i, ctx := h.issuer, r.Context()
	var body struct {
		Repository string `json:"repository"`
		Name       string `json:"name"`
		ID         string `json:"id"`
	}
	token, _ := credential(r, loginPrefix)
	if token == "" {
		refuseReport(w, http.StatusUnauthorized, "login")
		return
	}
	if !readJSON(r, &body) || len(body.Name) > 64 || strings.ContainsFunc(body.Name, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		fail(w, http.StatusBadRequest)
		return
	}
	if !i.permit("tokens", requestsPerMinute) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	l, repo, ok := h.loginRepository(w, r, token, body.Repository)
	if !ok {
		return
	}
	if !repo.Maintain {
		refuseReport(w, http.StatusForbidden, "maintain")
		return
	}
	held, err := i.tokens(ctx, repo.Tenant)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case "/v1/tokens/list":
		out := []tokenSummary{}
		for _, t := range held {
			out = append(out, tokenSummary{t.ID, t.Name, t.Created.UTC().Format(time.RFC3339)})
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
	case "/v1/tokens/revoke":
		for _, t := range held {
			if t.ID != body.ID {
				continue
			}
			if i.docs.remove(ctx, tokenDocs, t.Key) != nil {
				fail(w, http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		refuseReport(w, http.StatusNotFound, "token")
	default:
		if repo.Archived {
			hostFailure(w, errArchived)
			return
		}
		// An exchange asks GitHub about a private repository as the App. The
		// other hosts answer only for public ones, so a token for any other
		// could never be used.
		if repo.Visibility != "public" && i.hosts[l.Host].provider() != ciauth.GitHub {
			refuseReport(w, http.StatusForbidden, "private")
			return
		}
		value, err := randomValue(32)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		value = tokenPrefix + value
		hash := secretHash(value)
		stored := projectToken{Key: hash, ID: hash[:12], Tenant: repo.Tenant, Host: l.Host, Source: repo.Source, OwnerID: repo.OwnerID, Name: body.Name, CreatedBy: l.User, Created: i.now().UTC()}
		err = i.docs.createCapped(ctx, tokenDocs, "tenant", repo.Tenant, maxProjectTokens, hash, stored)
		if errors.Is(err, errFull) {
			refuseReport(w, http.StatusConflict, "limit")
			return
		}
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": value, "id": stored.ID})
	}
}
