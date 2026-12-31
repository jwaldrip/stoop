package hosted

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func factsRequest(t *testing.T, h *Handler, provider ciauth.Provider, host string) *http.Request {
	t.Helper()
	w := httptest.NewRecorder()
	if err := h.Sessions.set(w, sessionData{Kind: "session", Provider: string(provider), Host: host, Token: "member", Expiry: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(w.Result().Cookies()[0])
	return r
}

func TestGitLabPipelineFacts(t *testing.T) {
	var requests atomic.Int32
	const pipeline = `{"id":42,"project_id":7,"status":"success","sha":"abc","name":"Release"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/v4/projects/7/pipelines":
			if r.Header.Get("Authorization") != "" || r.URL.Query().Get("per_page") != "100" {
				t.Error("public report used credentials or requested the wrong page")
			}
			fmt.Fprint(w, `[`+pipeline+`,{"id":41,"project_id":7,"status":"running","sha":"def"},{"id":40,"project_id":9,"status":"failed"}]`)
		case "/api/v4/projects/7/pipelines/42":
			if r.Header.Get("Authorization") != "Bearer member" {
				t.Error("request not scoped to the signed-in reader")
			}
			fmt.Fprint(w, pipeline)
		case "/api/v4/projects/7/pipelines/42/jobs":
			if r.URL.Query().Get("include_retried") != "true" {
				t.Error("missing retried jobs")
			}
			fmt.Fprint(w, `[{"id":1,"pipeline":{"id":42,"project_id":7},"status":"success","duration":20.673712},{"id":2,"pipeline":{"id":42,"project_id":7},"status":"skipped","duration":null},{"id":3,"pipeline":{"id":42,"project_id":7},"status":"failed","duration":1.4}]`)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	h, _, _, _ := fixture(t)
	g := newGitLab()
	g.origin = func(host string) string {
		if host != gitlabHost {
			t.Errorf("wrong GitLab host: %s", host)
		}
		return srv.URL
	}
	h.providers = &providers{gitlab: g}
	route := projectRoute{Provider: ciauth.GitLab, Host: gitlabHost}
	project := Project{SourceID: "7", Mode: "public", Tenant: "gitlab:" + gitlabHost + ":7"}
	r := factsRequest(t, h, ciauth.GitLab, gitlabHost)
	sha := "abc"
	rows := []projectRow{{Key: "42", Commit: &sha}, {Key: "41", Commit: &sha}, {Key: "40"}}
	for i := range rows {
		rows[i].Run.ID = 42 - int64(i)
	}
	h.enrichProject(t.Context(), r, route, project, rows, false)
	if requests.Load() != 1 || rows[0].Facts == nil || rows[0].Facts.Conclusion != "success" || rows[0].Workflow == nil || *rows[0].Workflow != "Release" || rows[1].Facts != nil || rows[2].Facts != nil {
		t.Fatalf("list not bound to project, commit and pipeline: %+v", rows)
	}
	project.Mode = "private"
	rows[0].Facts = nil
	h.enrichProject(t.Context(), factsRequest(t, h, ciauth.GitLab, "elsewhere.example"), route, project, rows[:1], true)
	if requests.Load() != 1 || rows[0].Facts != nil {
		t.Fatal("a session for another instance reached GitLab")
	}
	h.enrichProject(t.Context(), r, route, project, rows[:1], true)
	if f := rows[0].Facts; f == nil || f.Jobs == nil || f.Jobs.Total != 3 || f.Jobs.NotRun != 1 || f.Jobs.Failed != 1 || f.Jobs.RunnerMS == nil || *f.Jobs.RunnerMS != 22074 || f.Jobs.Truncated {
		t.Fatalf("wrong job coverage or runner time: %+v", f)
	}
	if rows[0].Savings.RealizedMS != 0 || rows[0].Savings.PlannerMS != 0 || rows[0].Totals.Jobs != 0 {
		t.Fatal("provider skips changed the Stoop totals")
	}
}

func TestBitbucketPipelineFacts(t *testing.T) {
	const key = "abc00000-0000-4000-8000-000000000000"
	route := projectRoute{Provider: ciauth.Bitbucket, Org: "abc00000-0000-4000-8000-000000000001", Project: "abc00000-0000-4000-8000-000000000002"}
	base := "/repositories/{" + route.Org + "}/{" + route.Project + "}/pipelines/"
	path := base + "{" + key + "}"
	pipeline := `{"uuid":"{` + key + `}","state":{"name":"COMPLETED","result":{"name":"FAILED"}},"build_number":74,"run_number":1,"repository":{"full_name":"acme/app","uuid":"{` + route.Project + `}","workspace":{"uuid":"{` + route.Org + `}"}}}`
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer member" {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case base:
			fmt.Fprint(w, `{"values":[`+pipeline+`]}`)
		case path:
			fmt.Fprint(w, pipeline)
		case path + "/steps/":
			if r.URL.Query().Get("page") == "second" {
				fmt.Fprint(w, `{"values":[{"uuid":"b","state":{"name":"COMPLETED","result":{"name":"SKIPPED"}}}]}`)
				return
			}
			next := url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path, RawQuery: "page=second"}
			fmt.Fprintf(w, `{"values":[{"uuid":"a","state":{"name":"COMPLETED","result":{"name":"FAILED"}},"started_on":"2026-01-01T00:00:00Z","completed_on":"2026-01-01T00:00:04Z"}],"next":%q}`, next.String())
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	h, _, _, _ := fixture(t)
	b := newBitbucket("", "")
	b.api = srv.URL
	h.providers = &providers{bitbucket: b}
	project := Project{Tenant: route.tenant(), Mode: "private"}
	r := factsRequest(t, h, ciauth.Bitbucket, "")
	rows := []projectRow{{Key: "bca00000-0000-4000-8000-000000000000", pipelineID: key}}
	source := h.enrichProject(t.Context(), r, route, project, rows, false)
	if source != "bitbucket.org/acme/app" || rows[0].URL == nil || !strings.HasSuffix(*rows[0].URL, "/pipelines/results/74") || rows[0].Facts == nil || rows[0].Facts.Conclusion != "failure" {
		t.Fatalf("missing provider status and link: %+v", rows[0])
	}
	h.enrichProject(t.Context(), r, route, project, rows, true)
	if j := rows[0].Facts.Jobs; j == nil || j.Truncated || j.Failed != 1 || j.NotRun != 1 || j.Total != 2 || j.RunnerMS == nil || *j.RunnerMS != 4000 {
		t.Fatalf("wrong paginated coverage: %+v", j)
	}
	project.Mode, rows[0].Facts = "public", nil
	h.enrichProject(t.Context(), r, route, project, rows, true)
	if requests.Load() != 5 || rows[0].Facts != nil {
		t.Fatal("a public report used reader access or invented a result on refusal")
	}
}

func TestPublicBitbucketNameFollowsTheSignedIDs(t *testing.T) {
	f, _ := newBitbucketFixture(t)
	f.public[bbSource] = true
	const key = "88888888-8888-4888-8888-888888888888"
	bb := f.jobs["bitbucket"]
	bb.RunID = key
	f.jobs["bitbucket"] = bb
	f.published("bitbucket", jobBody("public", 1, 1, 0), bbReport)
	for _, tc := range []struct {
		repo, workspace string
		match           bool
	}{
		{bbRepo, bbWorkspace, true},
		{key, bbWorkspace, false},
		{bbRepo, key, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("used a reader's token on a public report")
			}
			fmt.Fprintf(w, `{"values":[{"uuid":"{%s}","repository":{"full_name":"team/app","uuid":"{%s}","workspace":{"uuid":"{%s}"}}}]}`, key, tc.repo, tc.workspace)
		}))
		f.h.providers.bitbucket.(*bitbucketClient).api = server.URL
		w := f.get(bbReport+"/data.json?view=report", nil)
		server.Close()
		var report projectReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Provider.Path != bbReport || len(report.Rows) != 1 || report.Rows[0].Key != key {
			t.Fatalf("the report changed identity: %d %.240s", w.Code, w.Body.String())
		}
		if tc.match {
			if report.Repo != "bitbucket.org/team/app" || report.Provider.Home == nil || *report.Provider.Home != "https://bitbucket.org/team/app" || report.Provider.Commits == nil {
				t.Fatalf("no source links for a confirmed name: %+v", report.Provider)
			}
		} else if report.Repo != bbSource || report.Provider.Home != nil || report.Provider.Commits != nil || report.Provider.Changes != nil {
			t.Fatalf("wrong repository received links: %+v", report.Provider)
		}
	}
}

func TestBitbucketLegacyRunNeedsItsOwnStep(t *testing.T) {
	const scope = "/repositories/{" + bbWorkspace + "}/{" + bbRepo + "}/pipelines/"
	const first = "{11111111-1111-4111-8111-111111111111}"
	const second = "{22222222-2222-4222-8222-222222222222}"
	const step = "33333333-3333-4333-8333-333333333333"
	const commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case scope:
			fmt.Fprintf(w, `{"values":[{"uuid":%q,"target":{"commit":{"hash":%q}},"state":{"name":"COMPLETED","result":{"name":"FAILED"}}},{"uuid":%q,"target":{"commit":{"hash":%q}},"state":{"name":"COMPLETED","result":{"name":"SUCCESSFUL"}}}]}`, first, commit, second, commit)
		case scope + first + "/steps/":
			fmt.Fprint(w, `{"values":[{"uuid":"{44444444-4444-4444-8444-444444444444}","state":{"name":"COMPLETED","result":{"name":"FAILED"}}}]}`)
		case scope + second + "/steps/":
			fmt.Fprint(w, `{"values":[{"uuid":"{`+step+`}","state":{"name":"COMPLETED","result":{"name":"SUCCESSFUL"}}}]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	b := newBitbucket("", "")
	b.api = srv.URL
	route := projectRoute{Provider: ciauth.Bitbucket, Org: bbWorkspace, Project: bbRepo}
	sha := commit
	rows := []projectRow{{Key: "55555555-5555-4555-8555-555555555555", Commit: &sha, stepID: step}}
	b.PipelineFacts(t.Context(), "", route, rows, true)
	if f := rows[0].Facts; f == nil || f.Conclusion != "success" || f.Jobs == nil || f.Jobs.Failed != 0 {
		t.Fatalf("matched by commit instead of step: %+v", f)
	}
	rows[0].Facts, rows[0].stepID = nil, "66666666-6666-4666-8666-666666666666"
	b.PipelineFacts(t.Context(), "", route, rows, true)
	if rows[0].Facts != nil {
		t.Fatal("the same commit without a matching step got an outcome")
	}
}

func TestPipelineGapIsNotAZero(t *testing.T) {
	for _, code := range []int{403, 429, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/jobs") {
				w.WriteHeader(code)
				return
			}
			fmt.Fprint(w, `{"id":1,"project_id":17,"status":"running"}`)
		}))
		g := newGitLab()
		g.origin = func(string) string { return srv.URL }
		rows := []projectRow{{Key: "1"}}
		g.PipelineFacts(t.Context(), gitlabHost, "", 17, rows, true)
		srv.Close()
		if f := rows[0].Facts; f == nil || f.Conclusion != "running" || f.Jobs != nil {
			t.Fatalf("jobs %d lost pipeline status or fabricated counts: %+v", code, f)
		}
	}
	j := jobFacts{RunnerMS: new(int64)}
	j.observe("success", nil)
	j.observe("running", nil)
	if j.finish(true).RunnerMS != nil || j.Pending != 1 {
		t.Fatal("missing elapsed time counted as a measured zero")
	}
}
