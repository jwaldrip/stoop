package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/publicrepo"
)

// account is a code host sign-in.
type account struct {
	access, refresh, user string
	expiry                time.Time
}

// repoAccess is what a code host says now about a repository and one user.
type repoAccess struct {
	Tenant, Source, Visibility, OwnerID string
	Push, Maintain                      bool
}

// codeHost is where a login's user signs in and where the issuer asks what
// they may do. Its tenants and sources are the ones that host's CI tokens
// name, so every run of a repository shares its passes.
type codeHost interface {
	provider() ciauth.Provider
	authorize(state, challenge string) string
	grant(ctx context.Context, code, verifier string) (account, error)
	renew(ctx context.Context, refresh string) (account, error)
	// repository takes the path under the host.
	repository(ctx context.Context, access, user, path string) (repoAccess, error)
	// public reports whether anyone can read a project token's repository.
	public(ctx context.Context, check publicrepo.Check, tenant, source string) (bool, error)
}

// oauthAccount reads an OAuth token response. A refused code or refresh token
// is errUnauthorized.
func oauthAccount(client *http.Client, req *http.Request) (account, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	if err != nil {
		return account{}, errGitHubTransient
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
		return account{}, errGitHubTransient
	}
	var result struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Expires int64  `json:"expires_in"`
		Type    string `json:"token_type"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&result)
	if err != nil || res.StatusCode != http.StatusOK || result.Access == "" || len(result.Access) > 4096 || len(result.Refresh) > 4096 || result.Expires <= 0 || !strings.EqualFold(result.Type, "bearer") {
		return account{}, errUnauthorized
	}
	return account{access: result.Access, refresh: result.Refresh, expiry: time.Now().Add(time.Duration(min(result.Expires, 8*3600)) * time.Second)}, nil
}

func formRequest(ctx context.Context, address string, form url.Values) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
}

// signedIn requires a refresh token, without which push access could not be
// checked again.
func signedIn(a account, err error) (account, error) {
	if err == nil && a.refresh == "" {
		return account{}, errUnauthorized
	}
	return a, err
}

type githubCodeHost struct{ g *githubClient }

func (githubCodeHost) provider() ciauth.Provider { return ciauth.GitHub }

func (h githubCodeHost) authorize(state, challenge string) string {
	q := url.Values{"client_id": {h.g.clientID}, "redirect_uri": {reportsOrigin + "/auth/callback"}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	return h.g.oauth + "/login/oauth/authorize?" + q.Encode()
}

func (h githubCodeHost) token(ctx context.Context, form url.Values) (account, error) {
	form.Set("client_id", h.g.clientID)
	form.Set("client_secret", h.g.secret)
	req, err := formRequest(ctx, h.g.oauth+"/login/oauth/access_token", form)
	if err != nil {
		return account{}, errDenied
	}
	return oauthAccount(h.g.client, req)
}

func (h githubCodeHost) user(ctx context.Context, access string) (id int64, name string, err error) {
	var out struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if err := h.g.call(ctx, http.MethodGet, h.g.api+"/user", access, nil, &out); err != nil {
		return 0, "", err
	}
	if out.ID <= 0 || !segmentPattern.MatchString(strings.ReplaceAll(out.Login, "[bot]", "")) {
		return 0, "", errDenied
	}
	return out.ID, out.Login, nil
}

func (h githubCodeHost) grant(ctx context.Context, code, verifier string) (account, error) {
	a, err := signedIn(h.token(ctx, url.Values{"code": {code}, "code_verifier": {verifier}, "redirect_uri": {reportsOrigin + "/auth/callback"}}))
	if err != nil {
		return a, err
	}
	id, _, err := h.user(ctx, a.access)
	a.user = strconv.FormatInt(id, 10)
	return a, err
}

func (h githubCodeHost) renew(ctx context.Context, refresh string) (account, error) {
	return h.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
}

// repository asks with the user's token who they are, which fails once they
// revoke Stoop, and with the App's what they may do in the repository.
func (h githubCodeHost) repository(ctx context.Context, access, user, path string) (repoAccess, error) {
	var none repoAccess
	if _, err := identity.RepositoryProject(path); err != nil {
		return none, errDenied
	}
	id, name, err := h.user(ctx, access)
	if err != nil {
		return none, err
	}
	if strconv.FormatInt(id, 10) != user {
		return none, errUnauthorized
	}
	jwt, err := h.g.jwt()
	if err != nil {
		return none, err
	}
	var install struct {
		ID int64 `json:"id"`
	}
	if err := h.g.call(ctx, http.MethodGet, h.g.api+"/repos/"+path+"/installation", jwt, nil, &install); err != nil {
		if errors.Is(err, errGitHubNotFound) {
			return none, errNotInstalled
		}
		return none, err
	}
	_, repo, _ := strings.Cut(path, "/")
	body, err := json.Marshal(map[string]any{"repositories": []string{repo}, "permissions": map[string]string{"metadata": "read"}})
	if err != nil {
		return none, err
	}
	var app struct {
		Token string `json:"token"`
	}
	if err := h.g.call(ctx, http.MethodPost, h.g.api+"/app/installations/"+strconv.FormatInt(install.ID, 10)+"/access_tokens", jwt, bytes.NewReader(body), &app); err != nil {
		return none, installationReadError(err)
	}
	var live githubRepo
	if err := h.g.call(ctx, http.MethodGet, h.g.api+"/repos/"+path, app.Token, nil, &live); err != nil {
		return none, installationReadError(err)
	}
	if live.ID <= 0 || live.Owner.ID <= 0 || !strings.EqualFold(live.FullName, path) {
		return none, errDenied
	}
	var granted struct {
		Permission string `json:"permission"`
		Role       string `json:"role_name"`
	}
	if err := h.g.call(ctx, http.MethodGet, h.g.api+"/repos/"+live.FullName+"/collaborators/"+url.PathEscape(name)+"/permission", app.Token, nil, &granted); err != nil {
		return none, installationReadError(err)
	}
	return repoAccess{
		Tenant: strconv.FormatInt(live.ID, 10), Source: "github.com/" + live.FullName, Visibility: live.Visibility, OwnerID: strconv.FormatInt(live.Owner.ID, 10),
		Push:     granted.Permission == "admin" || granted.Permission == "write",
		Maintain: granted.Permission == "admin" || granted.Role == "maintain",
	}, nil
}

func (githubCodeHost) public(ctx context.Context, check publicrepo.Check, _, source string) (bool, error) {
	return check(ctx, source, "")
}

type gitlabCodeHost struct {
	g            *gitlabClient
	host, client string
}

func (gitlabCodeHost) provider() ciauth.Provider { return ciauth.GitLab }

func (h gitlabCodeHost) authorize(state, challenge string) string {
	q := url.Values{"client_id": {h.client}, "redirect_uri": {reportsOrigin + gitlabCallback(h.host)}, "response_type": {"code"}, "scope": {"read_api"}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	return h.g.origin(h.host) + "/oauth/authorize?" + q.Encode()
}

func (h gitlabCodeHost) token(ctx context.Context, form url.Values) (account, error) {
	form.Set("client_id", h.client)
	form.Set("redirect_uri", reportsOrigin+gitlabCallback(h.host))
	req, err := formRequest(ctx, h.g.origin(h.host)+"/oauth/token", form)
	if err != nil {
		return account{}, errDenied
	}
	return oauthAccount(h.g.client, req)
}

func (h gitlabCodeHost) grant(ctx context.Context, code, verifier string) (account, error) {
	a, err := signedIn(h.token(ctx, url.Values{"code": {code}, "code_verifier": {verifier}, "grant_type": {"authorization_code"}}))
	if err != nil {
		return a, err
	}
	id, err := h.g.User(ctx, h.host, a.access)
	a.user = strconv.FormatInt(id, 10)
	return a, err
}

func (h gitlabCodeHost) renew(ctx context.Context, refresh string) (account, error) {
	return h.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
}

// GitLab's access levels: a developer pushes, a maintainer maintains.
const (
	gitlabDeveloper  = 30
	gitlabMaintainer = 40
)

func (h gitlabCodeHost) repository(ctx context.Context, access, user, path string) (repoAccess, error) {
	var none repoAccess
	var live struct {
		ID         int64  `json:"id"`
		Visibility string `json:"visibility"`
		Path       string `json:"path_with_namespace"`
		Namespace  struct {
			ID int64 `json:"id"`
		} `json:"namespace"`
	}
	if err := h.g.get(ctx, h.host, access, "/projects/"+url.PathEscape(path), &live); err != nil {
		return none, err
	}
	if live.ID <= 0 || live.Namespace.ID <= 0 || !strings.EqualFold(live.Path, path) || !validProjectPath(live.Path) {
		return none, errDenied
	}
	// Membership includes what groups grant.
	var member struct {
		Level int    `json:"access_level"`
		State string `json:"state"`
	}
	err := h.g.get(ctx, h.host, access, "/projects/"+strconv.FormatInt(live.ID, 10)+"/members/all/"+url.PathEscape(user), &member)
	if err != nil && !errors.Is(err, errDenied) {
		return none, err
	}
	active := member.State == "" || member.State == "active"
	return repoAccess{
		Tenant: "gitlab:" + h.host + ":" + strconv.FormatInt(live.ID, 10), Source: h.host + "/" + live.Path, Visibility: live.Visibility, OwnerID: strconv.FormatInt(live.Namespace.ID, 10),
		Push:     active && member.Level >= gitlabDeveloper,
		Maintain: active && member.Level >= gitlabMaintainer,
	}, nil
}

func (h gitlabCodeHost) public(ctx context.Context, _ publicrepo.Check, tenant, _ string) (bool, error) {
	live, err := h.g.Project(ctx, h.host, "", tenant[strings.LastIndexByte(tenant, ':')+1:])
	if errors.Is(err, errDenied) || errors.Is(err, errUnauthorized) {
		return false, nil
	}
	return err == nil && live.Visibility == "public", err
}

type bitbucketCodeHost struct{ b *bitbucketClient }

func (bitbucketCodeHost) provider() ciauth.Provider { return ciauth.Bitbucket }

func (h bitbucketCodeHost) authorize(state, _ string) string {
	q := url.Values{"client_id": {h.b.id}, "redirect_uri": {reportsOrigin + bitbucketCallbackPath}, "response_type": {"code"}, "state": {state}}
	return h.b.site + "/site/oauth2/authorize?" + q.Encode()
}

func (h bitbucketCodeHost) token(ctx context.Context, form url.Values) (account, error) {
	req, err := formRequest(ctx, h.b.site+"/site/oauth2/access_token", form)
	if err != nil {
		return account{}, errDenied
	}
	req.SetBasicAuth(h.b.id, h.b.secret)
	return oauthAccount(h.b.client, req)
}

// grant keeps no user ID: every question is asked with the user's own token.
func (h bitbucketCodeHost) grant(ctx context.Context, code, _ string) (account, error) {
	return signedIn(h.token(ctx, url.Values{"code": {code}, "grant_type": {"authorization_code"}, "redirect_uri": {reportsOrigin + bitbucketCallbackPath}}))
}

func (h bitbucketCodeHost) renew(ctx context.Context, refresh string) (account, error) {
	return h.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
}

func bitbucketID(braced string) (string, bool) {
	inner, open := strings.CutPrefix(strings.ToLower(braced), "{")
	inner, closed := strings.CutSuffix(inner, "}")
	return inner, open && closed && uuidPattern.MatchString(inner)
}

func (h bitbucketCodeHost) repository(ctx context.Context, access, _, path string) (repoAccess, error) {
	var none repoAccess
	live, err := h.b.Repository(ctx, access, path)
	if err != nil {
		return none, err
	}
	workspace, ok := bitbucketID(live.Workspace.UUID)
	repository, also := bitbucketID(live.UUID)
	if !ok || !also || !strings.EqualFold(live.FullName, path) {
		return none, errDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.b.api+"/user/workspaces/"+url.PathEscape("{"+workspace+"}")+"/permissions/repositories?"+url.Values{"q": {`repository.uuid="{` + repository + `}"`}}.Encode(), nil)
	if err != nil {
		return none, errDenied
	}
	req.Header.Set("Authorization", "Bearer "+access)
	var held struct {
		Values []struct {
			Permission string `json:"permission"`
			Repository struct {
				UUID string `json:"uuid"`
			} `json:"repository"`
		} `json:"values"`
	}
	if err := h.b.call(req, &held); err != nil && !errors.Is(err, errDenied) {
		return none, err
	}
	out := repoAccess{Tenant: "bitbucket:" + workspace + ":" + repository, Source: ciauth.BitbucketSource(workspace, repository), Visibility: "public", OwnerID: workspace}
	if live.Private {
		out.Visibility = "private"
	}
	for _, value := range held.Values {
		// Only an entry that names this repository counts.
		if id, ok := bitbucketID(value.Repository.UUID); ok && id == repository {
			out.Push = value.Permission == "admin" || value.Permission == "write"
			out.Maintain = value.Permission == "admin"
		}
	}
	return out, nil
}

func (bitbucketCodeHost) public(ctx context.Context, check publicrepo.Check, _, source string) (bool, error) {
	return check(ctx, source, "")
}
