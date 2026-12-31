package hosted

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestReportPaths(t *testing.T) {
	tests := []struct {
		path, owner, repo, redirect string
		run, attempt                int64
		json, ok                    bool
	}{
		{path: "/o/r", owner: "o", repo: "r", ok: true},
		{path: "/o/r/data.json", owner: "o", repo: "r", json: true, ok: true},
		{path: "/o/r/runs/1/attempts/2", owner: "o", repo: "r", run: 1, attempt: 2, ok: true},
		{path: "/o/r/runs/1/attempts/2/data.json", owner: "o", repo: "r", run: 1, attempt: 2, json: true, ok: true},
		{path: "/o/data.json", owner: "o", repo: "data.json", ok: true},
		{path: "/o/data.json/data.json", owner: "o", repo: "data.json", json: true, ok: true},
		{path: "/github/x/data.json", owner: "x", repo: "data.json", redirect: "/x/data.json", ok: true},
		{path: "/GitHub/o/r/runs/1/attempts/2/data.json", owner: "o", repo: "r", run: 1, attempt: 2, json: true, redirect: "/o/r/runs/1/attempts/2/data.json", ok: true},
		{path: "/github/github/r", owner: "github", repo: "r", ok: true},
		{path: "/github/Auth/r", owner: "Auth", repo: "r", ok: true},
		{path: "/github/v1/r", owner: "v1", repo: "r", ok: true},
		{path: "/github"},
		{path: "/github/r"},
		{path: "/auth/x"},
		{path: "/Auth/x"},
		{path: "/v1/x"},
		{path: "/o"},
		{path: "/o/r/"},
		{path: "//o/r"},
		{path: "/o/../r"},
		{path: "/o/r/extra"},
		{path: "/o/r/runs/0/attempts/1"},
		{path: "/o/r/runs/+1/attempts/1"},
		{path: "/o/r/runs/9223372036854775808/attempts/1"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got, ok := parseReport(tt.path)
			if ok != tt.ok || (ok && (got.Owner != tt.owner || got.Repo != tt.repo || got.Run != tt.run || got.Attempt != tt.attempt || got.JSON != tt.json || got.Redirect != tt.redirect)) {
				t.Fatalf("parseReport(%q) = %+v, %v", tt.path, got, ok)
			}
		})
	}
	for _, tt := range []struct{ owner, want string }{{"o", "/o/r"}, {"GitHub", "/github/GitHub/r"}, {"Auth", "/github/Auth/r"}, {"v1", "/github/v1/r"}} {
		if got := reportPath(tt.owner, "r", 0, 0); got != tt.want {
			t.Errorf("reportPath(%q) = %q", tt.owner, got)
		}
	}
}

func TestValidReturn(t *testing.T) {
	for _, path := range []string{"/o/r", "/o/data.json", "/github/Auth/r", "/o/r/runs/1/attempts/2"} {
		if !validReturn(path) {
			t.Errorf("rejected %q", path)
		}
	}
	for _, path := range []string{"//evil/x", "https://evil/x", "/github/o/r", "/o/r/data.json", "/o/r?x=y", "/o/r#x", "/auth/login", "/o/../x", "/o/r/runs/+1/attempts/2"} {
		if validReturn(path) {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestProjectRunPathsAndLoginReturns(t *testing.T) {
	h, _, _ := projectPageFixture(t, 0)
	const key = "12345678-1234-4123-8111-123456789012"
	for _, tc := range []struct {
		base, key                 string
		github, gitlab, bitbucket bool
	}{
		{gitlabReport + "/subgroup/repo", "123", false, true, false},
		{circleReport, key, true, true, true},
		{kiteReport, "9223372036854775809", true, true, true},
		{bbReport, key, false, false, true},
	} {
		path := tc.base + "/-/runs/" + tc.key
		for _, suffix := range []string{"", "/data.json"} {
			route, ok := parseProject(path + suffix)
			if !ok || route.JSON != (suffix != "") || route.basePath() != tc.base || route.path() != path || route.Run != tc.key {
				t.Fatalf("route %q: %+v %v", path+suffix, route, ok)
			}
			if h.githubReturn(path+suffix) != (tc.github && suffix == "") ||
				gitlabReturn(gitlabHost, path+suffix) != (tc.gitlab && suffix == "") ||
				bitbucketReturn(path+suffix) != (tc.bitbucket && suffix == "") {
				t.Fatalf("wrong provider return policy: %s", path+suffix)
			}
		}
	}
	if gitlabReturn("another.example", gitlabReport+"/-/runs/77") {
		t.Fatal("GitLab instance accepted another host's return")
	}
	for _, path := range []string{
		circleReport + "/-/runs", circleReport + "/-/runs/", circleReport + "/-/runs/../123",
		circleReport + "/-/runs/0", kiteReport + "/-/runs/+1", kiteReport + "/-/runs/17?x=1",
		bbReport + "/-/runs/" + key + "#x", gitlabReport + "/-/runs/1/-/runs/2",
		strings.Replace(circleReport, "github.com/acme/app", "github.com/../app", 1),
	} {
		if _, ok := parseProject(path); ok || h.githubReturn(path) || gitlabReturn(gitlabHost, path) || bitbucketReturn(path) {
			t.Errorf("unsafe project return accepted: %q", path)
		}
	}
}

func TestEntryAndRedirectAvoidReads(t *testing.T) {
	h, store, gh, _ := fixture(t)
	for _, tt := range []struct {
		path, location string
		status         int
	}{
		{"/", "", 200},
		{"/?repo=GitHub%2Fdocs", "/github/GitHub/docs", 303},
		{"/?repo=o%2Fr", "/o/r", 303},
		{"/?repo=private%2F..", "", 400},
		{"/?repo=o%2Fr&repo=x%2Fy", "", 400},
		{"/?repo=https%3A%2F%2Fevil", "", 400},
		{"/github/o/r?before=abc%2Bdef", "/o/r?before=abc%2Bdef", 308},
		{"/o/r/?gaps=1", "/o/r?gaps=1", 308},
		{"/github/GitHub/docs/", "/github/GitHub/docs", 308},
		{"/o/r/data.json/", "", 404},
		{"/GitHub/o/r/data.json?before=abc", "/o/r/data.json?before=abc", 308},
	} {
		w := request(h, "GET", tt.path, nil, nil)
		if w.Code != tt.status || w.Header().Get("Location") != tt.location {
			t.Errorf("%s: %d %q", tt.path, w.Code, w.Header().Get("Location"))
		}
		if tt.status == 308 && w.Body.Len() != 0 {
			t.Errorf("redirect body for %s", tt.path)
		}
		if tt.status == 400 && strings.Contains(w.Body.String(), "private") {
			t.Error("invalid entry echoed input")
		}
	}
	if store.lookups != 0 || gh.calls != 0 {
		t.Fatalf("entry or redirect accessed store or GitHub: %d %d", store.lookups, gh.calls)
	}
}

func TestReservedOwnerSetupSignInReturn(t *testing.T) {
	h, s, _, _ := fixture(t)
	s.missing = true
	for _, path := range []string{"/github/auth/project", "/github/v1/project", "/github/github/project"} {
		w := request(h, "GET", path, nil, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), url.QueryEscape(path)) {
			t.Fatalf("setup lost return path for %s: %d", path, w.Code)
		}
	}
}

func TestPrivateAndAbsentIndistinguishableAcrossRoutes(t *testing.T) {
	h, s, g, _ := fixture(t)
	s.repo.ID, s.repo.Mode, s.repo.Visibility = "2", "private", "private"
	s.rec.Mode = "private"
	g.repo.ID, g.repo.Visibility = 2, "private"
	value, err := h.Sessions.seal(sessionData{Kind: "session", UserID: 5, Token: "user", Expiry: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "__session", Value: value}
	base := "/example/project"
	for _, path := range []string{
		base, base + "?before=valid", base + "/data.json", base + "/data.json?view=report&page=2",
		fmt.Sprintf("%s/runs/%d/attempts/%d", base, s.rec.Run.ID, s.rec.Run.Attempt),
		fmt.Sprintf("%s/runs/%d/attempts/%d/data.json", base, s.rec.Run.ID, s.rec.Run.Attempt),
	} {
		s.missing = false
		private := request(h, "GET", path, nil, nil)
		s.missing = true
		absent := request(h, "GET", path, nil, nil)
		if private.Code != absent.Code || private.Body.String() != absent.Body.String() || private.Header().Get("Location") != absent.Header().Get("Location") {
			t.Fatalf("private and absent differ for %s", path)
		}
		if path != base && path != base+"?before=valid" && (strings.Contains(private.Body.String(), "example") || strings.Contains(private.Body.String(), "project")) {
			t.Fatalf("private name in response body for %s", path)
		}
		s.missing = false
		if w := request(h, "GET", path, nil, cookie); w.Code != 200 {
			t.Fatalf("authorized %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"//evil/x", "https://evil/x", "/github/o/r", "/o/r/data.json"} {
		if w := request(h, "GET", "/auth/login?return="+url.QueryEscape(path), nil, nil); w.Code != 400 {
			t.Fatalf("accepted return %q", path)
		}
	}
}
