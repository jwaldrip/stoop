package hosted

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	errUnauthorized    = errors.New("unauthorized")
	errDenied          = errors.New("denied")
	errGitHubNotFound  = errors.New("not found")
	errGitHubTransient = errors.New("temporarily unavailable")
	errGitHubQuota     = errors.New("GitHub request budget exhausted")
)

type githubRepo struct {
	ID            int64  `json:"id"`
	Visibility    string `json:"visibility"`
	DefaultBranch string `json:"default_branch"`
	Owner         struct {
		ID int64 `json:"id"`
	} `json:"owner"`
}
type githubRun struct {
	ID      int64   `json:"id"`
	Attempt int64   `json:"run_attempt"`
	HeadSHA string  `json:"head_sha"`
	Event   string  `json:"event"`
	Path    string  `json:"path"`
	Branch  *string `json:"head_branch"`
	Name    *string `json:"name"`
}
type labels struct {
	Branch   *string
	Workflow *string
}
type githubAPI interface {
	Installation(context.Context, string, string) (string, githubRepo, error)
	Run(context.Context, string, string, int64, int64) (githubRun, error)
	History(context.Context, string, string) (map[string]githubRun, error)
	Jobs(context.Context, string, string, int64, int64) error
	User(context.Context, string) (int64, error)
	Exchange(context.Context, string, string) (string, time.Time, error)
}

type githubClient struct {
	appID, clientID, secret string
	key                     *rsa.PrivateKey
	client                  *http.Client
	api, oauth              string
}

func NewGitHub(appID, clientID, secret, keyPEM string) (githubAPI, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("invalid app key")
	}
	var key *rsa.PrivateKey
	if k, e := x509.ParsePKCS1PrivateKey(block.Bytes); e == nil {
		key = k
	} else if k, e := x509.ParsePKCS8PrivateKey(block.Bytes); e == nil {
		key, _ = k.(*rsa.PrivateKey)
	}
	if key == nil || key.Validate() != nil || key.N.BitLen() < 2048 {
		return nil, errors.New("invalid app key")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &githubClient{appID: appID, clientID: clientID, secret: secret, key: key, api: "https://api.github.com", oauth: "https://github.com", client: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (g *githubClient) jwt() (string, error) {
	enc := base64.RawURLEncoding
	now := time.Now().Unix()
	b, _ := json.Marshal(map[string]any{"iat": now - 30, "exp": now + 540, "iss": g.appID})
	input := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(b)
	d := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, d[:])
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(sig), nil
}

func (g *githubClient) call(ctx context.Context, method, endpoint, token string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return errDenied
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := g.client.Do(req)
	if err != nil {
		return errGitHubTransient
	}
	defer res.Body.Close()
	if res.StatusCode == 401 {
		return errUnauthorized
	}
	if res.StatusCode == 404 {
		return errGitHubNotFound
	}
	// GitHub uses 403 for both denied access and an empty request bucket.
	// A quota refusal must not enable the public label fallback.
	if res.StatusCode == http.StatusForbidden && res.Header.Get("X-RateLimit-Remaining") == "0" {
		return errGitHubQuota
	}
	if res.StatusCode == 408 || res.StatusCode == 429 || res.StatusCode >= 500 {
		return errGitHubTransient
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errDenied
	}
	if remaining := res.Header.Get("X-RateLimit-Remaining"); remaining != "" {
		n, err := strconv.ParseInt(remaining, 10, 64)
		if err != nil || n < 0 {
			return errDenied
		}
		if n <= 10 {
			return errGitHubQuota
		}
	}
	if out == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil || json.Unmarshal(data, out) != nil {
		return errDenied
	}
	return nil
}

func (g *githubClient) Installation(ctx context.Context, repo, repoID string) (string, githubRepo, error) {
	var r githubRepo
	id, err := strconv.ParseInt(repoID, 10, 64)
	if err != nil || id <= 0 {
		return "", r, errDenied
	}
	jwt, err := g.jwt()
	if err != nil {
		return "", r, errDenied
	}
	var install struct {
		ID int64 `json:"id"`
	}
	if err = g.call(ctx, "GET", g.api+"/repos/"+repo+"/installation", jwt, nil, &install); err != nil {
		return "", r, err
	}
	if install.ID <= 0 {
		return "", r, errDenied
	}
	var tok struct {
		Token string `json:"token"`
	}
	body, _ := json.Marshal(map[string]any{"repository_ids": []int64{id}, "permissions": map[string]string{"actions": "read", "metadata": "read"}})
	if err = g.call(ctx, "POST", g.api+"/app/installations/"+strconv.FormatInt(install.ID, 10)+"/access_tokens", jwt, bytes.NewReader(body), &tok); err != nil || tok.Token == "" {
		return "", r, errDenied
	}
	if err = g.call(ctx, "GET", g.api+"/repos/"+repo, tok.Token, nil, &r); err != nil || r.ID <= 0 || r.Owner.ID <= 0 {
		return "", r, errDenied
	}
	return strconv.FormatInt(install.ID, 10) + ":" + tok.Token, r, nil
}

func (g *githubClient) Run(ctx context.Context, repo, token string, id, attempt int64) (githubRun, error) {
	var out githubRun
	err := g.call(ctx, "GET", fmt.Sprintf("%s/repos/%s/actions/runs/%d/attempts/%d", g.api, repo, id, attempt), token, nil, &out)
	return out, err
}

func (g *githubClient) History(ctx context.Context, repo, token string) (map[string]githubRun, error) {
	var out struct {
		Runs []githubRun `json:"workflow_runs"`
	}
	if err := g.call(ctx, "GET", g.api+"/repos/"+repo+"/actions/runs?per_page=100", token, nil, &out); err != nil {
		return nil, err
	}
	m := make(map[string]githubRun, len(out.Runs))
	for _, r := range out.Runs {
		m[fmt.Sprintf("%d/%d", r.ID, r.Attempt)] = r
	}
	return m, nil
}

func (g *githubClient) Jobs(ctx context.Context, repo, token string, id, attempt int64) error {
	return g.call(ctx, "GET", fmt.Sprintf("%s/repos/%s/actions/runs/%d/attempts/%d/jobs?per_page=1", g.api, repo, id, attempt), token, nil, nil)
}

func (g *githubClient) User(ctx context.Context, token string) (int64, error) {
	var out struct {
		ID int64 `json:"id"`
	}
	err := g.call(ctx, "GET", g.api+"/user", token, nil, &out)
	if err != nil {
		return 0, err
	}
	if out.ID <= 0 {
		return 0, errDenied
	}
	return out.ID, nil
}

func (g *githubClient) Exchange(ctx context.Context, code, verifier string) (string, time.Time, error) {
	form := url.Values{"client_id": {g.clientID}, "client_secret": {g.secret}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {"https://reports.stoop.build/auth/callback"}}
	req, err := http.NewRequestWithContext(ctx, "POST", g.oauth+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, errDenied
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := g.client.Do(req)
	if err != nil {
		return "", time.Time{}, errDenied
	}
	defer res.Body.Close()
	var result struct {
		AccessToken string `json:"access_token"`
		Expires     int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&result)
	if err != nil || res.StatusCode != 200 || result.AccessToken == "" || result.Expires <= 0 || !strings.EqualFold(result.TokenType, "bearer") {
		return "", time.Time{}, errDenied
	}
	if result.Expires > 8*3600 {
		result.Expires = 8 * 3600
	}
	return result.AccessToken, time.Now().Add(time.Duration(result.Expires) * time.Second), nil
}
