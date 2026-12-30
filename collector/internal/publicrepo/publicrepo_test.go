package publicrepo

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const refsType = "application/x-git-upload-pack-advertisement"

func TestCheck(t *testing.T) {
	var asked []string
	status, contentType, commitStatus := 200, refsType, 200
	check := New(roundTripper(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.Method+" "+r.URL.String())
		if r.Header.Get("Authorization") != "" {
			t.Error("check sent a credential")
		}
		code := status
		if !strings.HasSuffix(r.URL.Path, "/info/refs") {
			code = commitStatus
		}
		header := http.Header{"Content-Type": {contentType}}
		if code == 301 {
			header.Set("Location", "https://bitbucket.org/elsewhere")
		}
		return &http.Response{StatusCode: code, Header: header, Body: http.NoBody, Request: r}, nil
	}))
	for _, tc := range []struct {
		source        string
		status        int
		kind          string
		public, fails bool
	}{
		{"github.com/owner/repo", 200, refsType, true, false},
		{"gitlab.com/group/sub/app", 401, "text/plain", false, false},
		{"bitbucket.org/team/app", 301, "text/html", false, false},
		{"github.com/owner/repo", 200, "text/html", false, false},
		{"github.com/owner/repo", 429, "text/plain", false, true},
		{"github.com/owner/repo", 503, "text/plain", false, true},
		{"github.example.com/owner/repo", 200, refsType, false, false},
		{"github.com:8443/owner/repo", 200, refsType, false, false},
	} {
		status, contentType = tc.status, tc.kind
		public, err := check(t.Context(), tc.source, "")
		if public != tc.public || (err != nil) != tc.fails {
			t.Errorf("%s %d %s: %v %v", tc.source, tc.status, tc.kind, public, err)
		}
	}
	// Only the fixed hosts are ever asked, and redirects are not followed.
	want := []string{
		"GET https://github.com/owner/repo.git/info/refs?service=git-upload-pack",
		"GET https://gitlab.com/group/sub/app.git/info/refs?service=git-upload-pack",
		"GET https://bitbucket.org/team/app.git/info/refs?service=git-upload-pack",
	}
	if len(asked) != 6 || !slices.Equal(asked[:3], want) {
		t.Errorf("asked %q", asked)
	}

	status, contentType = 200, refsType
	sha := strings.Repeat("a1", 20)
	for _, tc := range []struct {
		source, commit, lookup string
		status                 int
		held, fails            bool
	}{
		{"github.com/owner/repo", sha, "HEAD https://github.com/owner/repo/commit/" + sha, 200, true, false},
		{"gitlab.com/group/sub/app", sha, "GET https://gitlab.com/api/v4/projects/group%2Fsub%2Fapp/repository/commits/" + sha, 200, true, false},
		{"bitbucket.org/team/app", sha, "GET https://api.bitbucket.org/2.0/repositories/team/app/commit/" + sha, 404, false, false},
		{"github.com/owner/repo", sha, "HEAD https://github.com/owner/repo/commit/" + sha, 429, false, true},
		// A branch name is no commit, so nothing is looked up for it.
		{"github.com/owner/repo", "HEAD", "", 200, false, false},
	} {
		asked, commitStatus = nil, tc.status
		held, err := check(t.Context(), tc.source, tc.commit)
		lookup := ""
		if len(asked) > 1 {
			lookup = asked[1]
		}
		if held != tc.held || (err != nil) != tc.fails || lookup != tc.lookup {
			t.Errorf("%s %s %d: %v %v %q", tc.source, tc.commit, tc.status, held, err, lookup)
		}
	}
}
