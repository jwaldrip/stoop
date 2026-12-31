package hosted

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGitLabCloudPublicReport(t *testing.T) {
	const path = "/-/gitlab/gitlab.com/group/app"
	const project = `"id":"gid://gitlab/Project/42","fullPath":"group/app","visibility":"public"`
	const pipeline = `"id":"gid://gitlab/Ci::Pipeline/100","status":"SUCCESS","name":"Checks","sha":"` +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"`
	const jobs = `"jobs":{"nodes":[{"id":"1","status":"SUCCESS","duration":31},{"id":"2","status":"SKIPPED"}],"pageInfo":{"hasNextPage":false}},"retries":{"nodes":[{"id":"3","status":"FAILED","duration":10}],"pageInfo":{"hasNextPage":false}}`
	const list = `{"data":{"project":{` + project + `,"pipelines":{"nodes":[{` + pipeline + `}]}}}}`
	const detail = `{"data":{"project":{` + project + `,"pipeline":{` + pipeline + `,` + jobs + `}}}}`
	f := newProjectFixture(t)
	identity := f.jobs["gitlab"]
	identity.Source, identity.Tenant, identity.Visibility = "gitlab.com/group/app", "gitlab:gitlab.com:42", "public"
	f.jobs["cloud"] = identity
	p := f.h.providers
	p.GitLab["gitlab.com"], p.Projects[identity.Tenant] = "app-id", true
	f.published("cloud", jobBody("public", 1, 3, 2), path)
	get := func(suffix string, status int, payload, extra string) *httptest.ResponseRecorder {
		t.Helper()
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			query := r.URL.Query().Get("query")
			if r.Method != "GET" || r.URL.Path != "/api/graphql" || r.Header.Get("Authorization") != "" || !strings.Contains(query, `project(fullPath:"group/app"){id fullPath visibility`) || !strings.Contains(query, extra) {
				t.Errorf("unexpected public read: %s %s", r.Method, r.URL)
			}
			if extra == "" && strings.Contains(query, "pipeline") {
				t.Error("legacy reader spent an optional pipeline read")
			}
			w.WriteHeader(status)
			fmt.Fprint(w, payload)
		}))
		defer srv.Close()
		p.gitlab.(*gitlabClient).origin = func(string) string { return srv.URL }
		w := f.get(path+suffix, userCookie(t, f.h))
		if calls.Load() != 1 {
			t.Fatalf("got %d provider requests on %s", calls.Load(), suffix)
		}
		return w
	}
	if w := get("/data.json", 200, list, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "stoop.project.history/1") {
		t.Fatalf("legacy: %d", w.Code)
	}
	const report = "/data.json?view=report"
	for _, tc := range []struct {
		status int
		body   string
	}{
		{429, "limited"}, {503, "temporary failure"}, {200, `{}`}, {200, `{"data":{"project":null},"errors":[{"message":"timeout"}]}`},
	} {
		w := get(report, tc.status, tc.body, "pipelines(")
		if w.Code != 503 || strings.Contains(w.Body.String(), "group/app") {
			t.Fatalf("unknown visibility served data or withdrew the project: %d", w.Code)
		}
	}
	var page projectReport
	w := get(report, 200, list, "pipelines(")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Rows) != 1 || page.Rows[0].Facts == nil || page.Rows[0].Facts.Conclusion != "success" {
		t.Fatalf("public report after outage: %d %.300s", w.Code, w.Body.String())
	}
	w = get(report, 200, `{"data":{"project":{`+project+`,"pipelines":null}},"errors":[{"path":["project","pipelines"]}]}`, "pipelines(")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"facts":null`) {
		t.Fatal("missing optional status broke the report or fabricated an outcome")
	}
	for _, partial := range []bool{false, true} {
		body := detail
		if partial {
			body = strings.Replace(body, `"hasNextPage":false`, `"hasNextPage":true`, 1)
		}
		w = get("/-/runs/100/data.json", 200, body, `pipeline(id:"gid://gitlab/Ci::Pipeline/100")`)
		var run projectRunPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &run) != nil || len(run.Rows) != 1 || run.Rows[0].Facts == nil {
			t.Fatalf("detail: %d %.300s", w.Code, w.Body.String())
		}
		j := run.Rows[0].Facts.Jobs
		if j == nil || j.Total != 3 || j.NotRun != 1 || j.Failed != 1 || j.Truncated != partial || (j.RunnerMS == nil) != partial || (!partial && *j.RunnerMS != 41000) {
			t.Fatalf("wrong coverage: %+v", j)
		}
	}
	// The name now belongs to another public project. Revoke the old report
	// instead of handing it to a new owner or relying on an earlier check.
	w = get(report, 200, strings.Replace(list, "Project/42", "Project/43", 1), "pipelines(")
	if w.Code != 401 || f.get(path+report, nil).Code != 401 {
		t.Fatal("a reused name exposed the old report")
	}
}
