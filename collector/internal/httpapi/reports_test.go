package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

func sample(source string) []byte {
	project, _ := identity.RepositoryProject("Example/Repo")
	r := schema.Report{V: 1, Source: source, Report: strings.Repeat("a", 32), Seq: 1, Project: project, Counters: schema.Counters{Checks: 1}}
	b, _ := json.Marshal(r)
	return b
}

type reportVerifier struct {
	subject oidc.Identity
	err     error
}

func (v reportVerifier) Verify(context.Context, string) (oidc.Identity, error) {
	return v.subject, v.err
}

func fixture() *Handler {
	return &Handler{Ingest: ingest.New(memory.New(), make([]byte, 32), nil), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportVerifier: reportVerifier{subject: testIdentity()}, ReportPolicy: testPolicy(), ReportsAccepted: true, DeveloperReportsAccepted: true}
}

func testIdentity() oidc.Identity {
	return oidc.Identity{Repository: "Example/Repo", RepositoryID: "1296269", OwnerID: "42", CheckRunID: "123", WorkflowRef: "Example/Repo/.github/workflows/ci.yml@refs/heads/main", Ref: "refs/heads/main", EventName: "push"}
}

func testPolicy() *ReportPolicy {
	return &ReportPolicy{Admissions: []Admission{{RepositoryID: "1296269", OwnerID: "42"}, {RepositoryID: "999", OwnerID: "42"}}}
}

func request(h *Handler, body []byte, contentType string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestStatusAndBodyRules(t *testing.T) {
	h := fixture()
	valid := sample(schema.GitHubActions)
	for i := range 2 {
		w := request(h, valid, "application/json")
		if w.Code != 204 || w.Body.Len() != 0 {
			t.Fatalf("iteration %d: %d", i, w.Code)
		}
	}
	cases := []struct {
		name    string
		body    []byte
		content string
		code    int
	}{
		{"bad media", valid, "text/plain", 415},
		{"malformed", []byte(`{"bad":1}`), "application/json", 400},
		{"oversized", bytes.Repeat([]byte("x"), 1025), "application/json", 413},
		{"duplicate", bytes.Replace(valid, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1), "application/json", 400},
		{"extra", bytes.Replace(valid, []byte(`"v":1`), []byte(`"v":1,"extra":1`), 1), "application/json", 400},
		{"source", sample("invalid"), "application/json", 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := request(fixture(), tc.body, tc.content)
			if w.Code != tc.code {
				t.Fatalf("got %d", w.Code)
			}
			if w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("unsafe error response")
			}
		})
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(bytes.Repeat([]byte("x"), 1025)))
	r.ContentLength = -1
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	w := httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatalf("chunked limit=%d", w.Code)
	}
	r = httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(valid))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	w = httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatalf("encoding=%d", w.Code)
	}
	h = fixture()
	h.ReportsAccepted = false
	if got := request(h, valid, "application/json").Code; got != 410 {
		t.Fatalf("disabled=%d", got)
	}
	h = fixture()
	h.DeveloperReportsAccepted = false
	if got := request(h, sample(schema.Developer), "application/json").Code; got != 410 {
		t.Fatalf("developer=%d", got)
	}
	if got := request(h, valid, "application/json").Code; got != 204 {
		t.Fatalf("CI=%d", got)
	}
	r = httptest.NewRequest(http.MethodGet, "/v1/reports", nil)
	w = httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 405 {
		t.Fatalf("method=%d", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, "/other", nil)
	w = httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("path=%d", w.Code)
	}
}

type panicStore struct{ store.Store }

func (panicStore) Update(context.Context, func(store.Tx) error) error {
	panic("planted-secret-in-panic")
}

func TestLogsNeverContainRequestOrPanic(t *testing.T) {
	h := fixture()
	h.Ingest = ingest.New(panicStore{memory.New()}, make([]byte, 32), nil)
	body := sample(schema.GitHubActions)
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	r.Header.Set("X-Planted", "planted-header-secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || w.Body.Len() != 0 {
		t.Fatalf("panic response=%d", w.Code)
	}
	var logs bytes.Buffer
	h.Logs.Flush(&logs)
	for _, marker := range []string{string(body), strings.Repeat("a", 32), strings.Repeat("b", 64), "planted-header-secret", "planted-secret-in-panic"} {
		if strings.Contains(logs.String(), marker) {
			t.Fatalf("request value in logs")
		}
	}
}

func TestInstanceLimit(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := fixture()
	h.Limits = limits.New(func() time.Time { return now })
	body := sample(schema.GitHubActions)
	for range 150 {
		if got := request(h, body, "application/json").Code; got != 204 {
			t.Fatalf("unexpected status %d", got)
		}
	}
	if got := request(h, body, "application/json").Code; got != 429 {
		t.Fatalf("limit=%d", got)
	}
	h.repoLimits["1296269"] = repoWindow{start: time.Now().Add(-time.Minute), count: 150}
	now = now.Add(time.Minute)
	if got := request(h, body, "application/json").Code; got != 204 {
		t.Fatalf("refill=%d", got)
	}
}

func TestAuthenticatedReports(t *testing.T) {
	valid := sample(schema.GitHubActions)
	h := fixture()
	db := &countingAuthStore{Store: memory.New()}
	h.Ingest = ingest.New(db, make([]byte, 32), nil)
	h.ReportPolicy = testPolicy()
	call := func(auth []string, body []byte) int {
		r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for _, value := range auth {
			r.Header.Add("Authorization", value)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := call(nil, valid); got != 410 {
		t.Fatalf("missing token=%d", got)
	}
	for _, values := range [][]string{{""}, {"Basic aaa.bbb.ccc"}, {"Bearer  aaa.bbb.ccc"}, {"Bearer aaa.bbb.ccc", "Bearer aaa.bbb.ccc"}} {
		if got := call(values, valid); got != 401 {
			t.Fatalf("malformed authorization=%d", got)
		}
	}
	subject := testIdentity()
	h.ReportVerifier = reportVerifier{err: oidc.ErrInvalid}
	for range 300 {
		if got := call([]string{"Bearer aaa.bbb.ccc"}, valid); got != 401 {
			t.Fatalf("forged token=%d", got)
		}
	}
	h.ReportVerifier = reportVerifier{err: oidc.ErrUnavailable}
	if got := call([]string{"Bearer aaa.bbb.ccc"}, valid); got != 503 {
		t.Fatalf("unavailable keys=%d", got)
	}
	h.ReportVerifier = reportVerifier{subject: oidc.Identity{Repository: subject.Repository, RepositoryID: "1234", OwnerID: subject.OwnerID, CheckRunID: subject.CheckRunID}}
	if got := call([]string{"Bearer aaa.bbb.ccc"}, valid); got != 410 {
		t.Fatalf("unapproved repository=%d", got)
	}
	h.ReportVerifier = reportVerifier{subject: oidc.Identity{Repository: subject.Repository, RepositoryID: subject.RepositoryID, OwnerID: subject.OwnerID}}
	if got := call([]string{"Bearer aaa.bbb.ccc"}, valid); got != 401 {
		t.Fatalf("missing check run=%d", got)
	}
	h.ReportVerifier = reportVerifier{subject: subject}
	var report schema.Report
	if err := json.Unmarshal(valid, &report); err != nil {
		t.Fatal(err)
	}
	report.Project = strings.Repeat("c", 64)
	wrong, _ := json.Marshal(report)
	if got := call([]string{"Bearer aaa.bbb.ccc"}, wrong); got != 400 {
		t.Fatalf("mismatched project=%d", got)
	}
	if db.calls != 0 {
		t.Fatalf("rejected requests touched store %d times", db.calls)
	}
	if got := call([]string{"Bearer aaa.bbb.ccc"}, valid); got != 204 {
		t.Fatalf("valid token=%d", got)
	}
	sum := sha256.Sum256([]byte("stoop metrics job v1\n1296269\n123"))
	id := hex.EncodeToString(sum[:16])
	project, _ := identity.RepositoryIDProject(subject.RepositoryID)
	pkey, _ := identity.PKey(make([]byte, 32), project)
	err := db.Update(context.Background(), func(tx store.Tx) error {
		job, found, err := tx.Job(id)
		if err != nil || !found || job.PKey != pkey || job.Seq != 1 {
			return errors.New("verified job not stored under expected ID and project")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	report.Project, _ = identity.RepositoryProject(subject.Repository)
	report.Report = strings.Repeat("d", 32)
	report.Seq = 2
	report.Checks = 2
	updated, _ := json.Marshal(report)
	if got := call([]string{"Bearer aaa.bbb.ccc"}, updated); got != 204 {
		t.Fatalf("update=%d", got)
	}
	err = db.Update(context.Background(), func(tx store.Tx) error {
		job, found, err := tx.Job(id)
		if err != nil || !found || job.Seq != 2 || job.Counters.Checks != 2 {
			return errors.New("same verified job did not update")
		}
		if _, found, err = tx.Job(report.Report); err != nil || found {
			return errors.New("untrusted report ID was stored")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAdmittedEventsAndDelegatedSourceDedup(t *testing.T) {
	direct := testIdentity()
	for _, tc := range []struct {
		event, ref, file string
	}{
		{"push", "refs/heads/main", "collector.yml"},
		{"pull_request", "refs/pull/23/merge", "ci.yml"},
		{"merge_group", "refs/heads/gh-readonly-queue/main/pr-23", "ci.yml"},
	} {
		s := direct
		s.EventName, s.Ref = tc.event, tc.ref
		s.WorkflowRef = s.Repository + "/.github/workflows/" + tc.file + "@" + tc.ref
		if ok, delegated := testPolicy().allows(s); !ok || delegated {
			t.Fatalf("refused direct %s %s", tc.event, tc.ref)
		}
	}
	for _, ref := range []string{"refs/pull/0/merge", "refs/pull/01/merge", "refs/pull/23/head", "refs/heads/gh-readonly-queue/main/"} {
		s := direct
		s.Ref, s.EventName = ref, "pull_request"
		if strings.Contains(ref, "gh-readonly") {
			s.EventName = "merge_group"
		}
		s.WorkflowRef = s.Repository + "/.github/workflows/ci.yml@" + ref
		if ok, _ := testPolicy().allows(s); ok {
			t.Fatalf("accepted invalid ref %s", ref)
		}
	}

	db := &countingAuthStore{Store: memory.New()}
	h := fixture()
	h.Ingest = ingest.New(db, make([]byte, 32), nil)
	delegated := direct
	delegated.RepositoryID = "999"
	delegated.EventName = "workflow_run"
	delegated.WorkflowRef = "Example/Repo/.github/workflows/stoop-report.yml@refs/heads/main"
	call := func(s oidc.Identity, source string, headers []string) int {
		h.ReportVerifier = reportVerifier{subject: s}
		r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(sample(source)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
		for _, header := range headers {
			r.Header.Add("X-Stoop-Source-Check-Run-Id", header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, headers := range [][]string{nil, {""}, {"0"}, {"01"}, {"+1"}, {"1,2"}, {"123", "124"}, {strings.Repeat("9", 21)}} {
		if got := call(delegated, schema.GitHubActions, headers); got != 400 {
			t.Fatalf("bad delegated header status=%d", got)
		}
	}
	if got := call(direct, schema.GitHubActions, []string{"123"}); got != 400 {
		t.Fatalf("direct source header status=%d", got)
	}
	if got := call(delegated, schema.Developer, []string{"12"}); got != 400 {
		t.Fatalf("delegated developer status=%d", got)
	}
	bad := delegated
	bad.CheckRunID = "0"
	if got := call(bad, schema.GitHubActions, []string{"12"}); got != 401 {
		t.Fatalf("bad caller check run status=%d", got)
	}
	bad = delegated
	bad.OwnerID = "43"
	if got := call(bad, schema.GitHubActions, []string{"12"}); got != 410 {
		t.Fatalf("crossed owner status=%d", got)
	}
	for name, mutate := range map[string]func(*oidc.Identity){
		"wrong event": func(s *oidc.Identity) { s.EventName = "push" },
		"wrong ref":   func(s *oidc.Identity) { s.Ref = "refs/heads/other" },
		"wrong repository in workflow": func(s *oidc.Identity) {
			s.WorkflowRef = "Other/Repo/.github/workflows/stoop-report.yml@refs/heads/main"
		},
		"wrong workflow": func(s *oidc.Identity) { s.WorkflowRef = "Example/Repo/.github/workflows/ci.yml@refs/heads/main" },
		"reusable workflow": func(s *oidc.Identity) {
			s.JobWorkflowRef = "Other/Repo/.github/workflows/stoop-report.yml@refs/heads/main"
		},
		"crossed repo": func(s *oidc.Identity) { s.RepositoryID = "1296269" },
	} {
		bad = delegated
		mutate(&bad)
		if got := call(bad, schema.GitHubActions, []string{"12"}); got != 410 {
			t.Fatalf("%s status=%d", name, got)
		}
	}
	if db.calls != 0 {
		t.Fatalf("invalid requests reached store %d times", db.calls)
	}
	for _, id := range []string{"12", "12", "13"} {
		if got := call(delegated, schema.GitHubActions, []string{id}); got != 204 {
			t.Fatalf("delegated report status=%d", got)
		}
	}
	if got := call(direct, schema.GitHubActions, nil); got != 204 {
		t.Fatalf("direct report status=%d", got)
	}
	for _, tc := range []struct {
		repo string
		jobs int64
	}{{"999", 2}, {"1296269", 1}} {
		project, _ := identity.RepositoryIDProject(tc.repo)
		pkey, _ := identity.PKey(make([]byte, 32), project)
		agg, err := db.Aggregate(context.Background(), store.Filter{PKey: pkey, Source: store.CI, Days: []string{time.Now().UTC().Format("2006-01-02")}})
		if err != nil || agg.Jobs != tc.jobs || agg.Counters.Checks != tc.jobs {
			t.Fatalf("report totals for admitted project: jobs=%d checks=%d err=%v", agg.Jobs, agg.Counters.Checks, err)
		}
	}
	for _, item := range []struct{ repo, id string }{{"999", "12"}, {"999", "13"}, {"1296269", "123"}} {
		hash := sha256.Sum256([]byte("stoop metrics job v1\n" + item.repo + "\n" + item.id))
		if err := db.Update(context.Background(), func(tx store.Tx) error {
			_, found, err := tx.Job(hex.EncodeToString(hash[:16]))
			if err != nil || !found {
				return errors.New("expected distinct job missing")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepositoryLimitDoesNotLimitOtherRepositories(t *testing.T) {
	h := fixture()
	valid := sample(schema.GitHubActions)
	for range 150 {
		if got := request(h, valid, "application/json").Code; got != 204 {
			t.Fatalf("first repository=%d", got)
		}
	}
	for range 400 {
		if got := request(h, valid, "application/json").Code; got != 429 {
			t.Fatalf("repository limit=%d", got)
		}
	}
	other := testIdentity()
	other.RepositoryID = "999"
	other.EventName = "workflow_run"
	other.WorkflowRef = "Example/Repo/.github/workflows/stoop-report.yml@refs/heads/main"
	h.ReportVerifier = reportVerifier{subject: other}
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(valid))
	r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Stoop-Source-Check-Run-Id", "123")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got := w.Code; got != 204 {
		t.Fatalf("second repository=%d", got)
	}
}

func TestReportPolicyRejectsBeforeQuotaAndStorage(t *testing.T) {
	h := fixture()
	db := &countingAuthStore{Store: memory.New()}
	h.Ingest = ingest.New(db, make([]byte, 32), nil)
	h.ReportPolicy = testPolicy()
	good := testIdentity()
	cases := []struct {
		name string
		edit func(*oidc.Identity)
	}{
		{"other repository", func(s *oidc.Identity) { s.RepositoryID = "1234" }},
		{"other owner", func(s *oidc.Identity) { s.OwnerID = "43" }},
		{"wrong event", func(s *oidc.Identity) { s.EventName = "pull_request" }},
		{"wrong ref", func(s *oidc.Identity) { s.Ref = "refs/pull/1/merge" }},
		{"other workflow", func(s *oidc.Identity) { s.WorkflowRef = "other" }},
		{"collector with foreign reusable workflow", func(s *oidc.Identity) {
			s.WorkflowRef = "Example/Repo/.github/workflows/collector.yml@refs/heads/main"
			s.JobWorkflowRef = "foreign"
		}},
		{"other reusable workflow", func(s *oidc.Identity) { s.WorkflowRef = "collector"; s.JobWorkflowRef = "other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subject := good
			tc.edit(&subject)
			h.ReportVerifier = reportVerifier{subject: subject}
			for range 301 {
				if got := request(h, sample(schema.GitHubActions), "application/json").Code; got != 410 {
					t.Fatalf("unapproved identity status=%d", got)
				}
			}
		})
	}
	if len(h.repoLimits) != 0 || db.calls != 0 {
		t.Fatal("refused identities spent quota or reached storage")
	}
	for _, subject := range []oidc.Identity{
		good,
		{Repository: "Example/Repo", RepositoryID: "1296269", OwnerID: "42", CheckRunID: "124", WorkflowRef: "Example/Repo/.github/workflows/collector.yml@refs/heads/main", JobWorkflowRef: "Example/Repo/.github/workflows/collector-deploy.yml@refs/heads/main", Ref: "refs/heads/main", EventName: "push"},
	} {
		h.ReportVerifier = reportVerifier{subject: subject}
		if got := request(h, []byte("{}"), "application/json").Code; got != 400 {
			t.Fatalf("approved identity status=%d", got)
		}
	}
}

// The first configured pair is Stoop's own admitted repository.
func productionReportHandler() (*Handler, *countingAuthStore) {
	h := fixture()
	db := &countingAuthStore{Store: memory.New()}
	h.Ingest = ingest.New(db, make([]byte, 32), nil)
	h.ReportPolicy = &ReportPolicy{Admissions: []Admission{{RepositoryID: "1461965814", OwnerID: "43164"}}}
	return h, db
}

func TestProductionReportPolicyAcceptsOnlyStoopsOwnApprovedWorkflows(t *testing.T) {
	ci := "Example/Repo/.github/workflows/ci.yml@refs/heads/main"
	collector := "Example/Repo/.github/workflows/collector.yml@refs/heads/main"
	proof := "Example/Repo/.github/workflows/collector-deploy.yml@refs/heads/main"
	approved := oidc.Identity{Repository: "Example/Repo", RepositoryID: "1461965814", OwnerID: "43164", CheckRunID: "123", Ref: "refs/heads/main", EventName: "push"}
	for name, edit := range map[string]func(*oidc.Identity){
		"ci job without job_workflow_ref":     func(s *oidc.Identity) { s.WorkflowRef = ci },
		"ci job whose job_workflow_ref is ci": func(s *oidc.Identity) { s.WorkflowRef = ci; s.JobWorkflowRef = ci },
		"collector proof job":                 func(s *oidc.Identity) { s.WorkflowRef = collector; s.JobWorkflowRef = proof },
	} {
		t.Run("accepts "+name, func(t *testing.T) {
			h, db := productionReportHandler()
			subject := approved
			edit(&subject)
			h.ReportVerifier = reportVerifier{subject: subject}
			if got := request(h, sample(schema.GitHubActions), "application/json").Code; got != 204 {
				t.Fatalf("approved identity status=%d", got)
			}
			if db.calls == 0 {
				t.Fatal("approved report did not reach storage")
			}
		})
	}
	foreign := map[string]func(*oidc.Identity){
		"another repository":                   func(s *oidc.Identity) { s.RepositoryID = "2"; s.Repository = "foreign/repo" },
		"same name, other repository":          func(s *oidc.Identity) { s.RepositoryID = "1461965815" },
		"other owner":                          func(s *oidc.Identity) { s.OwnerID = "1" },
		"pull request mismatched workflow ref": func(s *oidc.Identity) { s.EventName = "pull_request"; s.Ref = "refs/pull/1/merge" },
		"pull_request_target":                  func(s *oidc.Identity) { s.EventName = "pull_request_target" },
		"workflow_run event":                   func(s *oidc.Identity) { s.EventName = "workflow_run" },
		"schedule event":                       func(s *oidc.Identity) { s.EventName = "schedule" },
		"feature branch":                       func(s *oidc.Identity) { s.Ref = "refs/heads/feature" },
		"tag":                                  func(s *oidc.Identity) { s.Ref = "refs/tags/v1" },
		"main in another namespace":            func(s *oidc.Identity) { s.Ref = "refs/heads/main/x" },
		"other workflow file": func(s *oidc.Identity) {
			s.WorkflowRef = "jwaldrip/stoop/.github/workflows/pytest-trial.yml@refs/heads/main"
		},
		"ci workflow on a branch": func(s *oidc.Identity) { s.WorkflowRef = "jwaldrip/stoop/.github/workflows/ci.yml@refs/heads/feature" },
		"ci workflow in a fork":   func(s *oidc.Identity) { s.WorkflowRef = "someone/stoop/.github/workflows/ci.yml@refs/heads/main" },
		"ci calling a reusable job": func(s *oidc.Identity) {
			s.WorkflowRef = ci
			s.JobWorkflowRef = "other/repo/.github/workflows/x.yml@refs/heads/main"
		},
		"collector with mismatched ref": func(s *oidc.Identity) { s.WorkflowRef = collector; s.Ref = "refs/heads/feature" },
		"collector with other job ref":  func(s *oidc.Identity) { s.WorkflowRef = collector; s.JobWorkflowRef = ci },
		"proof workflow alone":          func(s *oidc.Identity) { s.WorkflowRef = proof; s.JobWorkflowRef = proof },
		"no workflow":                   func(s *oidc.Identity) { s.WorkflowRef = "" },
	}
	for name, edit := range foreign {
		t.Run("refuses "+name, func(t *testing.T) {
			h, db := productionReportHandler()
			subject := approved
			subject.WorkflowRef = ci
			edit(&subject)
			h.ReportVerifier = reportVerifier{subject: subject}
			for range 100 {
				if got := request(h, sample(schema.GitHubActions), "application/json").Code; got != 410 {
					t.Fatalf("foreign identity status=%d", got)
				}
			}
			if len(h.repoLimits) != 0 || db.calls != 0 {
				t.Fatal("refused identity spent quota or reached storage")
			}
		})
	}
}
