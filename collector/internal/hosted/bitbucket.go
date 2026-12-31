package hosted

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

// bitbucketCallbackPath is what the OAuth consumer registers.
const bitbucketCallbackPath = "/auth/bitbucket/callback"

// noRepository names no repository. Bitbucket answers 401 to a dead token and
// otherwise that there is nothing here.
const noRepository = "{00000000-0000-0000-0000-000000000000}/{00000000-0000-0000-0000-000000000000}"

// bitbucketTokenLimit keeps the sealed session inside a browser's cookie.
const bitbucketTokenLimit = 2800

type bitbucketRepository struct {
	UUID      string    `json:"uuid"`
	Private   bool      `json:"is_private"`
	FullName  string    `json:"full_name"`
	CreatedAt time.Time `json:"created_on"`
	Workspace struct {
		UUID string `json:"uuid"`
	} `json:"workspace"`
}

// bitbucketAPI reads Bitbucket Cloud with a reader's token.
type bitbucketAPI interface {
	Exchange(ctx context.Context, code string) (string, time.Time, error)
	// Repository takes workspace/repository, by name or by braced ID, and
	// succeeds when the reader may read it.
	Repository(ctx context.Context, token, ref string) (bitbucketRepository, error)
	// Check succeeds while the token holds.
	Check(ctx context.Context, token string) error
	PipelineFacts(ctx context.Context, token string, route projectRoute, rows []projectRow, detail bool) string
}

type bitbucketClient struct {
	id, secret string
	// api and site are replaced by tests.
	api, site string
	client    *http.Client
}

func newBitbucket(id, secret string) *bitbucketClient {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &bitbucketClient{
		id: id, secret: secret, api: "https://api.bitbucket.org/2.0", site: "https://bitbucket.org",
		client: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// call maps refusals onto the errors the GitHub client uses.
func (b *bitbucketClient) call(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	res, err := b.client.Do(req)
	if err != nil {
		return errGitHubTransient
	}
	defer res.Body.Close()
	switch code := res.StatusCode; {
	case code == http.StatusUnauthorized:
		return errUnauthorized
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		return errGitHubTransient
	case code < 200 || code >= 300:
		return errDenied
	}
	return githubJSON(res.Body, out, 1<<20)
}

// Exchange completes an authorization code. The consumer is confidential:
// Bitbucket Cloud documents no PKCE.
func (b *bitbucketClient) Exchange(ctx context.Context, code string) (string, time.Time, error) {
	form := url.Values{"code": {code}, "grant_type": {"authorization_code"}, "redirect_uri": {reportsOrigin + bitbucketCallbackPath}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.site+"/site/oauth2/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, errDenied
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(b.id, b.secret)
	var result struct {
		AccessToken string `json:"access_token"`
		Expires     int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := b.call(req, &result); err != nil {
		return "", time.Time{}, err
	}
	if result.AccessToken == "" || len(result.AccessToken) > bitbucketTokenLimit || result.Expires <= 0 || !strings.EqualFold(result.TokenType, "bearer") {
		return "", time.Time{}, errDenied
	}
	return result.AccessToken, time.Now().Add(time.Duration(min(result.Expires, 8*3600)) * time.Second), nil
}

func (b *bitbucketClient) get(ctx context.Context, token, ref string, out any) error {
	workspace, repository, ok := strings.Cut(ref, "/")
	if !ok || workspace == "" || repository == "" || strings.Contains(repository, "/") {
		return errDenied
	}
	return b.read(ctx, token, "/repositories/"+url.PathEscape(workspace)+"/"+url.PathEscape(repository), out)
}

func (b *bitbucketClient) read(ctx context.Context, token, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.api+path, nil)
	if err != nil {
		return errDenied
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return b.call(req, out)
}

func (b *bitbucketClient) Repository(ctx context.Context, token, ref string) (bitbucketRepository, error) {
	var out bitbucketRepository
	if err := b.get(ctx, token, ref, &out); err != nil {
		return bitbucketRepository{}, err
	}
	if out.UUID == "" || !validProjectPath(out.FullName) {
		return bitbucketRepository{}, errDenied
	}
	return out, nil
}

func (b *bitbucketClient) Check(ctx context.Context, token string) error {
	err := b.get(ctx, token, noRepository, &struct{}{})
	if errors.Is(err, errDenied) {
		return nil
	}
	return err
}

// bitbucketView asks Bitbucket about the repository the path names before
// looking at what is stored, so a reader without access and a missing project
// take the same path.
func (h *Handler) bitbucketView(w http.ResponseWriter, r *http.Request, route projectRoute) {
	p, ctx := h.providers, r.Context()
	project, err := p.store.Project(ctx, route.tenant())
	if err != nil && !errors.Is(err, ErrNotFound) {
		fail(w, 503)
		return
	}
	admitted, listed := h.admits(project.Tenant)
	found := err == nil && admitted
	if found && project.Mode == "public" {
		if !h.permitView(listed) || !h.permit("project:"+project.Tenant, 200) {
			fail(w, 429)
			return
		}
		public := false
		if p.Public != nil {
			if public, err = p.Public(ctx, project.Source, ""); err != nil {
				fail(w, 503)
				return
			}
		}
		if public {
			h.renderProject(w, r, route, project, nil)
			return
		}
		if p.store.WithdrawProject(ctx, project) != nil {
			fail(w, 503)
			return
		}
		found = false
	}
	// Without sign-in there is nothing but public reports.
	if p.BitbucketClientID == "" {
		fail(w, 404)
		return
	}
	session, err := h.Sessions.read(r, "session")
	if err != nil || session.Provider != string(ciauth.Bitbucket) {
		h.notShown(w, route, false)
		return
	}
	live, err := p.bitbucket.Repository(ctx, session.Token, "{"+route.Org+"}/{"+route.Project+"}")
	if err != nil {
		h.readFailure(w, route, err, false)
		return
	}
	if !found || project.Mode != "private" || !strings.EqualFold(live.UUID, "{"+route.Project+"}") || !strings.EqualFold(live.Workspace.UUID, "{"+route.Org+"}") {
		h.notShown(w, route, true)
		return
	}
	// The token signs only IDs; the reader is shown the name Bitbucket gave.
	project.Source = "bitbucket.org/" + live.FullName
	h.renderProject(w, r, route, project, nil)
}

func (h *Handler) bitbucketLogin(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("return")
	if !bitbucketReturn(path) {
		fail(w, 400)
		return
	}
	// The state is bound to this provider. There is no challenge to send.
	nonce, _, ok := h.startLogin(w, r, sessionData{Provider: string(ciauth.Bitbucket), Return: path})
	if !ok {
		return
	}
	q := url.Values{"client_id": {h.providers.BitbucketClientID}, "redirect_uri": {reportsOrigin + bitbucketCallbackPath}, "response_type": {"code"}, "state": {nonce}}
	http.Redirect(w, r, "https://bitbucket.org/site/oauth2/authorize?"+q.Encode(), http.StatusFound)
}

// bitbucketReturn accepts Bitbucket report pages and those of CircleCI and
// Buildkite projects, whose source may be there.
func bitbucketReturn(path string) bool {
	route, ok := parseProject(path)
	return ok && !route.JSON && route.Provider != ciauth.GitLab
}

func (h *Handler) bitbucketFinish(w http.ResponseWriter, r *http.Request) {
	state, code, ok := h.takeState(w, r, string(ciauth.Bitbucket))
	if !ok {
		return
	}
	if state.Device != "" {
		h.deviceSigned(w, r, state, code)
		return
	}
	if !bitbucketReturn(state.Return) {
		fail(w, 400)
		return
	}
	token, expiry, err := h.providers.bitbucket.Exchange(r.Context(), code)
	if err != nil || token == "" || !expiry.After(time.Now()) {
		fail(w, 403)
		return
	}
	if h.Sessions.set(w, sessionData{Kind: "session", Provider: state.Provider, Token: token, Expiry: expiry.Unix()}) != nil {
		fail(w, 503)
		return
	}
	http.Redirect(w, r, state.Return, http.StatusFound)
}
