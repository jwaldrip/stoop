package hosted

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func TestOpenAdmissionPublishesUnlistedProjectsWithinCeilings(t *testing.T) {
	f := newProjectFixture(t)
	const unlisted = "gitlab:gitlab.example:43"
	f.gitlab.projects["group/other"] = gitlabProject{ID: 43, Visibility: "public"}
	id := f.jobs["gitlab"]
	id.Tenant, id.Source, id.Visibility = unlisted, "gitlab.example/group/other", "public"
	f.jobs["other"] = id
	usage := NewUsage(hostedDatabase(t))
	body := jobBody("public", 1, 1, 0)
	report := strings.Replace(gitlabReport, "group/app", "group/other", 1)
	if w := f.publish("other", body); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"tenant"`) {
		t.Fatalf("listed-only service admitted an unlisted project: %d %s", w.Code, w.Body.String())
	}

	f.h.Admission = OpenAdmission(usage)
	f.h.Admission.Project = Allowance{Reports: 2, Bytes: 1 << 20}
	f.h.Admission.All = Allowance{Reports: 3, Bytes: 1 << 20}
	f.published("other", body, report)
	f.published("other", body, report)
	if w := f.publish("other", body); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"quota"`) {
		t.Fatalf("past the project's ceiling: %d %s", w.Code, w.Body.String())
	}
	if w := f.get(report+"/data.json", nil); w.Code != http.StatusOK {
		t.Fatalf("unlisted public report: %d", w.Code)
	}
	// Listed projects spend nothing; unlisted ones share what is left.
	f.published("gitlab", jobBody("private", 1, 1, 0), gitlabReport)
	second := f.jobs["other"]
	second.Tenant = "gitlab:gitlab.example:44"
	second.Source = "gitlab.example/group/third"
	f.jobs["third"] = second
	f.published("third", body, strings.Replace(gitlabReport, "group/app", "group/third", 1))
	if w := f.publish("third", body); w.Code != http.StatusTooManyRequests {
		t.Fatalf("past the shared ceiling: %d %s", w.Code, w.Body.String())
	}
	f.published("gitlab", jobBody("private", 2, 1, 0), gitlabReport)

	// A denied project can neither publish nor be read, listed or not.
	f.h.Admission.Deny = map[string]bool{unlisted: true, "gitlab:gitlab.example:42": true}
	for _, token := range []string{"other", "gitlab"} {
		if w := f.publish(token, jobBody("private", 3, 1, 0)); w.Code != http.StatusForbidden {
			t.Fatalf("denied %s published: %d", token, w.Code)
		}
	}
	if w := f.get(report+"/data.json", nil); w.Code == http.StatusOK {
		t.Fatal("served a denied project's report")
	}
}

func TestDeniedCircleCIProjectCoversEverySource(t *testing.T) {
	h := Handler{Admission: Admission{Open: true, Deny: map[string]bool{"circleci:org:project": true}}, providers: &providers{}}
	for tenant, want := range map[string]bool{
		"circleci:org:project:github.com~a~b": false,
		"circleci:org:other:github.com~a~b":   true,
		string(ciauth.Bitbucket) + ":a:b":     true,
	} {
		if admitted, _ := h.admits(tenant); admitted != want {
			t.Errorf("%s admitted %v", tenant, admitted)
		}
	}
}

func TestOpenAdmissionForGitHubRepositories(t *testing.T) {
	h, _, _, _ := reportFixture(t, map[string]struct{}{"9": {}}, map[string]string{"11": "21"})
	if h.access("2", "1", "public").admitted {
		t.Fatal("listed-only service admitted an unlisted owner")
	}
	h.Admission = OpenAdmission(nil)
	for _, tc := range []struct {
		name, owner, repo, visibility, mode string
		allowed, listed                     bool
	}{
		{"unlisted public", "2", "1", "public", "public", true, false},
		{"unlisted private", "2", "1", "private", "private", true, false},
		{"private as public", "2", "1", "private", "public", false, false},
		{"listed owner", "9", "1", "public", "public", true, true},
		{"pinned", "21", "11", "private", "private", true, true},
		{"transferred pin stays shut", "2", "11", "private", "private", false, false},
	} {
		a := h.access(tc.owner, tc.repo, tc.visibility)
		if a.allows(tc.mode) != tc.allowed || a.listed != tc.listed {
			t.Errorf("%s: %+v", tc.name, a)
		}
	}
	h.Admission.Deny = map[string]bool{"1": true}
	if h.access("9", "1", "public").admitted {
		t.Fatal("admitted a denied repository")
	}
}

func TestOpenAdmissionChargesUnlistedGitHubPublishes(t *testing.T) {
	h, s, g, _ := reportFixture(t, map[string]struct{}{"9": {}}, nil)
	raw, _ := json.Marshal(s.rec)
	h.Admission = OpenAdmission(NewUsage(hostedDatabase(t)))
	h.Admission.Project.Reports = 1
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 204 || !s.published {
		t.Fatalf("unlisted publish: %d %s", w.Code, w.Body.String())
	}
	s.published = false
	calls := g.calls
	for range 2 {
		if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 429 || !strings.Contains(w.Body.String(), `"quota"`) || s.published || g.calls != calls {
			t.Fatalf("past the ceiling: %d %s, %d GitHub calls", w.Code, w.Body.String(), g.calls-calls)
		}
	}
}

func TestRefusedBuildkiteReportLeavesNoPin(t *testing.T) {
	f := newProjectFixture(t)
	source := strings.Replace(jobBody("private", 1, 1, 0), `"v":1,`, `"v":1,"source":"https://github.com/acme/secret.git",`, 1)
	if w := f.publish("kite", source); w.Code != http.StatusForbidden || len(f.pins) != 0 {
		t.Fatalf("source refusal pinned %v: %d %s", f.pins, w.Code, w.Body.String())
	}
	delete(f.h.providers.Projects, kiteTenant)
	f.h.Admission = OpenAdmission(NewUsage(hostedDatabase(t)))
	f.h.Admission.Project = Allowance{}
	if w := f.publish("kite", strings.Replace(source, "acme/secret", "acme/app", 1)); w.Code != http.StatusTooManyRequests || len(f.pins) != 0 {
		t.Fatalf("quota refusal pinned %v: %d %s", f.pins, w.Code, w.Body.String())
	}
}

func TestUnlistedReportReadsAreBounded(t *testing.T) {
	f := newProjectFixture(t)
	f.gitlab.projects["group/app"] = gitlabProject{ID: 42, Visibility: "public"}
	id := f.jobs["gitlab"]
	id.Visibility = "public"
	f.jobs["gitlab"] = id
	delete(f.h.providers.Projects, id.Tenant)
	f.h.Admission = OpenAdmission(NewUsage(hostedDatabase(t)))
	f.published("gitlab", jobBody("public", 1, 1, 0), gitlabReport)
	first := f.get(gitlabReport+"/data.json", nil)
	// A later publish shows once the held rows expire, so readers can't
	// make the store read them again.
	f.published("gitlab", jobBody("public", 2, 3, 0), gitlabReport)
	if again := f.get(gitlabReport+"/data.json", nil); first.Code != 200 || again.Body.String() != first.Body.String() {
		t.Fatalf("rows were read again: %d %s then %s", first.Code, first.Body.String(), again.Body.String())
	}
	views := 2
	for ; views <= unlistedViews; views++ {
		if f.get(gitlabReport+"/data.json", nil).Code == http.StatusTooManyRequests {
			break
		}
	}
	if views != unlistedViews {
		t.Fatalf("unlisted views stopped after %d", views)
	}
}

func TestUsageCeilingsAreSharedAndDaily(t *testing.T) {
	usage := NewUsage(hostedDatabase(t))
	project, all := Allowance{Reports: 3, Bytes: 100}, Allowance{Reports: 10, Bytes: 150}
	for i, tc := range []struct {
		tenant, day string
		size        int64
		want        bool
	}{
		{"one", "2026-01-01", 90, true},
		{"one", "2026-01-01", 11, false}, // the project's bytes
		{"two", "2026-01-01", 61, false}, // everyone's bytes
		{"two", "2026-01-01", 60, true},  // a refusal charged nothing
		{"one", "2026-01-02", 90, true},  // a new date starts over
		{"two", "2026-01-01", 1, false},  // a late request still counts on its date
		{"one", "2026-01-02", 11, false}, // and left the new date's use alone
	} {
		got, err := usage.Spend(t.Context(), tc.tenant, tc.day, tc.size, project, all)
		if err != nil || got != tc.want {
			t.Fatalf("spend %d: %v, %v", i, got, err)
		}
	}
}
