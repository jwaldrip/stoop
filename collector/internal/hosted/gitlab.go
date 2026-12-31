package hosted

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type gitlabProject struct {
	ID         int64     `json:"id"`
	Visibility string    `json:"visibility"`
	CreatedAt  time.Time `json:"created_at"`
}

// gitlabAPI reads a GitLab instance with a reader's token, or with none.
type gitlabAPI interface {
	Exchange(ctx context.Context, host, clientID, code, verifier string) (string, time.Time, error)
	User(ctx context.Context, host, token string) (int64, error)
	// Project takes a project's ID or full path.
	Project(ctx context.Context, host, token, ref string) (gitlabProject, error)
	PublicReport(ctx context.Context, id, path, run string, includeFacts bool) (*publicGitLabReport, error)
	// Pipelines and Branches succeed when the reader may list them.
	Pipelines(ctx context.Context, host, token string, id int64) error
	Branches(ctx context.Context, host, token string, id int64) error
	PipelineFacts(ctx context.Context, host, token string, id int64, rows []projectRow, detail bool)
}

type gitlabClient struct {
	client *http.Client
	// origin is replaced by tests. Hosts come from configuration only.
	origin func(host string) string
}

func newGitLab() *gitlabClient {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &gitlabClient{
		origin: func(host string) string { return "https://" + host },
		client: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// call maps refusals onto the errors the GitHub client uses.
func (g *gitlabClient) call(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	res, err := g.client.Do(req)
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
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		return nil
	}
	return githubJSON(res.Body, out, 1<<20)
}

func (g *gitlabClient) get(ctx context.Context, host, token, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.origin(host)+"/api/v4"+path, nil)
	if err != nil {
		return errDenied
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return g.call(req, out)
}

// Exchange completes a public client's authorization code with PKCE.
func (g *gitlabClient) Exchange(ctx context.Context, host, clientID, code, verifier string) (string, time.Time, error) {
	form := url.Values{"client_id": {clientID}, "code": {code}, "code_verifier": {verifier}, "grant_type": {"authorization_code"}, "redirect_uri": {reportsOrigin + gitlabCallback(host)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.origin(host)+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, errDenied
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var result struct {
		AccessToken string `json:"access_token"`
		Expires     int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := g.call(req, &result); err != nil {
		return "", time.Time{}, err
	}
	if result.AccessToken == "" || len(result.AccessToken) > 2048 || result.Expires <= 0 || !strings.EqualFold(result.TokenType, "bearer") {
		return "", time.Time{}, errDenied
	}
	return result.AccessToken, time.Now().Add(time.Duration(min(result.Expires, 8*3600)) * time.Second), nil
}

func (g *gitlabClient) User(ctx context.Context, host, token string) (int64, error) {
	var out struct {
		ID int64 `json:"id"`
	}
	if err := g.get(ctx, host, token, "/user", &out); err != nil {
		return 0, err
	}
	if out.ID <= 0 {
		return 0, errDenied
	}
	return out.ID, nil
}

func (g *gitlabClient) Pipelines(ctx context.Context, host, token string, id int64) error {
	return g.get(ctx, host, token, "/projects/"+strconv.FormatInt(id, 10)+"/pipelines?per_page=1", nil)
}

func (g *gitlabClient) Branches(ctx context.Context, host, token string, id int64) error {
	return g.get(ctx, host, token, "/projects/"+strconv.FormatInt(id, 10)+"/repository/branches?per_page=1", nil)
}

func (g *gitlabClient) Project(ctx context.Context, host, token, ref string) (gitlabProject, error) {
	var out gitlabProject
	if err := g.get(ctx, host, token, "/projects/"+url.PathEscape(ref), &out); err != nil {
		return gitlabProject{}, err
	}
	if out.ID <= 0 {
		return gitlabProject{}, errDenied
	}
	return out, nil
}
