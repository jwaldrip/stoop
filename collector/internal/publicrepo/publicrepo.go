// Package publicrepo asks a source host, with no credential, whether anyone
// can read a repository and whether it holds a commit.
package publicrepo

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// hosts are the only hosts asked about a repository.
var hosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.org": true}

var commitPattern = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// Check reports whether anyone can clone a host/path source and, when commit
// is not empty, whether that repository holds it.
type Check func(ctx context.Context, source, commit string) (bool, error)

// New asks each host for the repository's references, then for the commit. A
// redirect or a refusal means no.
func New(transport http.RoundTripper) Check {
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ask := func(ctx context.Context, method, address string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, address, nil)
		if err != nil {
			return nil, err
		}
		// GitHub serves the Git protocol to Git clients.
		req.Header.Set("User-Agent", "git/stoop")
		res, err := client.Do(req)
		if err != nil {
			return nil, errors.New("source host unavailable")
		}
		res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
			return nil, errors.New("source host unavailable")
		}
		return res, nil
	}
	return func(ctx context.Context, source, commit string) (bool, error) {
		host, path, _ := strings.Cut(source, "/")
		if !hosts[host] || path == "" {
			return false, nil
		}
		refs := url.URL{Scheme: "https", Host: host, Path: "/" + path + ".git/info/refs", RawQuery: "service=git-upload-pack"}
		res, err := ask(ctx, http.MethodGet, refs.String())
		if err != nil || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/x-git-upload-pack-advertisement" {
			return false, err
		}
		if commit == "" {
			return true, nil
		}
		address, method := commitAddress(host, path, commit)
		if address == "" {
			return false, nil
		}
		res, err = ask(ctx, method, address)
		return err == nil && res.StatusCode == http.StatusOK, err
	}
}

// commitAddress is where a host answers 200 to anyone for a commit of a
// public repository. GitHub's web page serves it because its API allows an
// anonymous caller only 60 requests an hour.
func commitAddress(host, path, commit string) (string, string) {
	if !commitPattern.MatchString(commit) || (host != "gitlab.com" && strings.Count(path, "/") != 1) {
		return "", ""
	}
	switch host {
	case "github.com":
		u := url.URL{Scheme: "https", Host: host, Path: "/" + path + "/commit/" + commit}
		return u.String(), http.MethodHead
	case "gitlab.com":
		return "https://gitlab.com/api/v4/projects/" + url.PathEscape(path) + "/repository/commits/" + commit, http.MethodGet
	}
	u := url.URL{Scheme: "https", Host: "api.bitbucket.org", Path: "/2.0/repositories/" + path + "/commit/" + commit}
	return u.String(), http.MethodGet
}
