package hosted

import (
	"net/url"
	"testing"
)

func TestProviderReportLookup(t *testing.T) {
	h, store, github, _ := fixture(t)
	h.providers = &providers{Providers: Providers{GitLab: map[string]string{gitlabHost: "client"}, CircleCI: true, Buildkite: true, Bitbucket: true}}
	for input, want := range map[string]string{
		gitlabHost + "/group/app":                     gitlabReport,
		"https://" + gitlabHost + "/group/app/sub":    gitlabReport + "/sub",
		reportsOrigin + circleReport:                  circleReport,
		reportsOrigin + kiteReport + "/-/runs/123":    kiteReport + "/-/runs/123",
		reportsOrigin + bbReport:                      bbReport,
		reportsOrigin + "/acme/app":                   "/acme/app",
		reportsOrigin + ".example/" + bbReport:        "",
		reportsOrigin + "/auth/login":                 "",
		reportsOrigin + gitlabReport + "/data.json":   "",
		reportsOrigin + kiteReport + "/-/runs/../abc": "",
		"https://unknown.example/group/project":       "",
	} {
		w := request(h, "GET", "/?repo="+url.QueryEscape(input), nil, nil)
		code := 303
		if want == "" {
			code = 400
		}
		if w.Code != code || w.Header().Get("Location") != want {
			t.Errorf("lookup %q: %d, %q; want %d, %q", input, w.Code, w.Header().Get("Location"), code, want)
		}
	}
	if store.lookups != 0 || github.calls != 0 {
		t.Fatal("the chooser queried private report availability")
	}
}
