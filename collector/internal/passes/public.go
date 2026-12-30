package passes

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// publicHosts are the only hosts the service asks about a repository.
var publicHosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.org": true}

// NewPublicProbe reports whether anyone can clone a host/path source, by
// asking its host for the repository's references with no credential. A
// redirect or a refusal means not public.
func NewPublicProbe(transport http.RoundTripper) func(context.Context, string) (bool, error) {
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, source string) (bool, error) {
		host, path, _ := strings.Cut(source, "/")
		if !publicHosts[host] || path == "" {
			return false, nil
		}
		u := url.URL{Scheme: "https", Host: host, Path: "/" + path + ".git/info/refs", RawQuery: "service=git-upload-pack"}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return false, err
		}
		// GitHub serves the Git protocol to Git clients.
		req.Header.Set("User-Agent", "git/stoop-passes")
		res, err := client.Do(req)
		if err != nil {
			return false, errors.New("source host unavailable")
		}
		defer res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
			return false, errors.New("source host unavailable")
		}
		return res.StatusCode == http.StatusOK && res.Header.Get("Content-Type") == "application/x-git-upload-pack-advertisement", nil
	}
}
