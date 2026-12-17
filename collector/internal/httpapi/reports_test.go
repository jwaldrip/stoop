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
	"strconv"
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
	policy, err := ParseDenied("none")
	if err != nil {
		panic(err)
	}
	return policy
}

func TestParseDenied(t *testing.T) {
	entries := make([]string, 200)
	for i := range entries {
		entries[i] = "repo:" + strconv.Itoa(i+1)
	}
	for _, input := range []string{"none", "repo:1,owner:1", strings.Join(entries, ",")} {
		if _, err := ParseDenied(input); err != nil {
			t.Fatalf("valid deny list %q: %v", input, err)
		}
	}
	for _, input := range []string{
		"", "none,repo:1", "repo:0", "owner:01", "repo:+1",
		"repo:1,repo:1", "owner:1,owner:1", "other:1", "repo:1,",
		strings.Join(append(entries, "owner:1"), ","),
	} {
		if _, err := ParseDenied(input); err == nil {
			t.Fatalf("accepted invalid deny list %q", input)
		}
	}
	policy, err := ParseDenied("repo:1,owner:42")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	project, _ := identity.RepositoryIDProject("1")
	want, _ := identity.PKey(key, project)
	handles, err := policy.DeniedHandles(key)
	if err != nil || len(handles) != 1 || handles[0] != want {
		t.Fatalf("denied handles=%v err=%v", handles, err)
	}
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
	h.ReportPolicy, _ = ParseDenied("repo:1234")
	h.ReportVerifier = reportVerifier{subject: oidc.Identity{Repository: subject.Repository, RepositoryID: "1234", OwnerID: subject.OwnerID, CheckRunID: subject.CheckRunID}}
	if got := call([]string{"Bearer aaa.bbb.ccc"}, valid); got != 410 {
		t.Fatalf("denied repository=%d", got)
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

func TestDelegatedCompleteTimingReachesGlobalWorkTotals(t *testing.T) {
	db := memory.New()
	h := fixture()
	h.Ingest = ingest.New(db, make([]byte, 32), nil)
	delegated := testIdentity()
	delegated.EventName = "workflow_run"
	delegated.WorkflowRef = "Example/Repo/.github/workflows/stoop-report.yml@refs/heads/main"
	h.ReportVerifier = reportVerifier{subject: delegated}

	project, _ := identity.RepositoryProject("Example/Repo")
	baseline, work := int64(300), int64(100)
	report := schema.Report{
		V: 1, Source: schema.GitHubActions, Report: strings.Repeat("a", 32), Seq: 1,
		Project: project, Counters: schema.Counters{Checks: 2, Skipped: 1, SavedMS: 200, LargestSavedMS: 200},
		BaselineMS: &baseline, WorkMS: &work,
	}
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	r.Header.Set("X-Stoop-Source-Check-Run-Id", "456")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delegated report status=%d", w.Code)
	}
	day := time.Now().UTC().Format("2006-01-02")
	agg, err := db.Aggregate(context.Background(), store.Filter{Source: store.CI, Days: []string{day}})
	if err != nil {
		t.Fatal(err)
	}
	if want := (store.Work{Jobs: 1, BaselineMS: baseline, WorkMS: work}); agg.Timed.Work != want {
		t.Fatalf("work totals=%+v, want %+v", agg.Timed.Work, want)
	}
}

func TestAdmittedEventsAndDelegatedSourceDedup(t *testing.T) {
	direct := testIdentity()
	db := &countingAuthStore{Store: memory.New()}
	h := fixture()
	h.Ingest = ingest.New(db, make([]byte, 32), nil)
	delegated := direct
	delegated.RepositoryID = "999"
	delegated.EventName = "workflow_run"
	delegated.Ref = "refs/heads/master"
	delegated.WorkflowRef = "Example/Repo/.github/workflows/stoop-report.yml@refs/heads/master"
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
	for _, headers := range [][]string{{""}, {"0"}, {"01"}, {"+1"}, {"1,2"}, {"123", "124"}, {strings.Repeat("9", 21)}} {
		if got := call(delegated, schema.GitHubActions, headers); got != 400 {
			t.Fatalf("bad delegated header status=%d", got)
		}
	}
	if got := call(direct, schema.GitHubActions, []string{"123"}); got != 403 {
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
	for name, mutate := range map[string]func(*oidc.Identity){
		"wrong event": func(s *oidc.Identity) { s.EventName = "push" },
		"wrong ref":   func(s *oidc.Identity) { s.Ref = "refs/heads/other" },
		"wrong repository in workflow": func(s *oidc.Identity) {
			s.WorkflowRef = "Other/Repo/.github/workflows/stoop-report.yml@refs/heads/master"
		},
		"wrong workflow": func(s *oidc.Identity) { s.WorkflowRef = "Example/Repo/.github/workflows/ci.yml@refs/heads/master" },
		"reusable workflow": func(s *oidc.Identity) {
			s.JobWorkflowRef = "Other/Repo/.github/workflows/stoop-report.yml@refs/heads/master"
		},
		"empty branch": func(s *oidc.Identity) { s.Ref = "refs/heads/" },
	} {
		bad = delegated
		mutate(&bad)
		if got := call(bad, schema.GitHubActions, []string{"12"}); got != 403 {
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
	delegated.JobWorkflowRef = delegated.WorkflowRef
	if got := call(delegated, schema.GitHubActions, []string{"13"}); got != 204 {
		t.Fatalf("delegated matching reusable workflow status=%d", got)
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
		if w := request(h, valid, "application/json"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
			t.Fatalf("repository limit=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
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
	for _, tc := range []struct {
		name, deny string
	}{
		{"repository", "repo:1296269"},
		{"owner", "owner:42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := fixture()
			db := &countingAuthStore{Store: memory.New()}
			h.Ingest = ingest.New(db, make([]byte, 32), nil)
			h.ReportPolicy, _ = ParseDenied(tc.deny)
			for range 301 {
				if got := request(h, sample(schema.GitHubActions), "application/json").Code; got != 410 {
					t.Fatalf("denied identity status=%d", got)
				}
			}
			if len(h.repoLimits) != 0 || len(h.ownerLimits) != 0 || db.calls != 0 {
				t.Fatal("denied identity spent quota or reached storage")
			}
		})
	}
}

func TestOpenDirectReports(t *testing.T) {
	for name, edit := range map[string]func(*oidc.Identity){
		"other repository and owner": func(s *oidc.Identity) { s.Repository = "Other/Project"; s.RepositoryID = "1234"; s.OwnerID = "77" },
		"master branch": func(s *oidc.Identity) {
			s.Ref = "refs/heads/master"
			s.WorkflowRef = "Example/Repo/.github/workflows/build.yml@refs/heads/master"
		},
		"arbitrary event and workflow": func(s *oidc.Identity) {
			s.EventName = "schedule"
			s.WorkflowRef = "different"
			s.JobWorkflowRef = "foreign"
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := fixture()
			subject := testIdentity()
			edit(&subject)
			h.ReportVerifier = reportVerifier{subject: subject}
			var report schema.Report
			if err := json.Unmarshal(sample(schema.GitHubActions), &report); err != nil {
				t.Fatal(err)
			}
			report.Project, _ = identity.RepositoryProject(subject.Repository)
			body, _ := json.Marshal(report)
			if got := request(h, body, "application/json").Code; got != 204 {
				t.Fatalf("direct report status=%d", got)
			}
		})
	}
}

func TestDelegationForbiddenBeforeReadingBody(t *testing.T) {
	for name, edit := range map[string]func(*oidc.Identity){
		"wrong event":    func(s *oidc.Identity) { s.EventName = "push" },
		"wrong workflow": func(s *oidc.Identity) { s.WorkflowRef = s.Repository + "/.github/workflows/other.yml@" + s.Ref },
		"foreign reusable workflow": func(s *oidc.Identity) {
			s.JobWorkflowRef = "Other/Repo/.github/workflows/stoop-report.yml@refs/heads/master"
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := fixture()
			db := &countingAuthStore{Store: memory.New()}
			h.Ingest = ingest.New(db, make([]byte, 32), nil)
			subject := testIdentity()
			subject.EventName = "workflow_run"
			subject.Ref = "refs/heads/master"
			subject.WorkflowRef = subject.Repository + "/.github/workflows/stoop-report.yml@" + subject.Ref
			edit(&subject)
			h.ReportVerifier = reportVerifier{subject: subject}
			body := &countingAuthBody{Reader: strings.NewReader("{invalid")}
			r := httptest.NewRequest(http.MethodPost, "/v1/reports", body)
			r.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Stoop-Source-Check-Run-Id", "123")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 403 || body.reads != 0 || db.calls != 0 || len(h.repoLimits) != 0 || len(h.ownerLimits) != 0 {
				t.Fatalf("status=%d body reads=%d store calls=%d", w.Code, body.reads, db.calls)
			}
		})
	}
}

func TestOwnerLimitDoesNotLimitOtherOwners(t *testing.T) {
	h := fixture()
	valid := sample(schema.GitHubActions)
	first := testIdentity()
	for i := range 200 {
		subject := first
		if i >= 150 {
			subject.RepositoryID = "999"
		}
		h.ReportVerifier = reportVerifier{subject: subject}
		if got := request(h, valid, "application/json").Code; got != 204 {
			t.Fatalf("owner request %d: status=%d", i, got)
		}
	}
	h.ReportVerifier = reportVerifier{subject: oidc.Identity{Repository: first.Repository, RepositoryID: "1000", OwnerID: first.OwnerID, CheckRunID: first.CheckRunID}}
	if w := request(h, valid, "application/json"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("owner limit=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
	h.ReportVerifier = reportVerifier{subject: oidc.Identity{Repository: first.Repository, RepositoryID: "1001", OwnerID: "43", CheckRunID: first.CheckRunID}}
	if got := request(h, valid, "application/json").Code; got != 204 {
		t.Fatalf("other owner status=%d", got)
	}
}

func TestGlobalReportLimitRetryAfter(t *testing.T) {
	h := fixture()
	valid := sample(schema.GitHubActions)
	for i := range 300 {
		subject := testIdentity()
		subject.RepositoryID = strconv.Itoa(1000 + i/100)
		subject.OwnerID = strconv.Itoa(2000 + i/100)
		h.ReportVerifier = reportVerifier{subject: subject}
		if got := request(h, valid, "application/json").Code; got != 204 {
			t.Fatalf("global request %d: status=%d", i, got)
		}
	}
	subject := testIdentity()
	subject.RepositoryID = "2000"
	subject.OwnerID = "3000"
	h.ReportVerifier = reportVerifier{subject: subject}
	if w := request(h, valid, "application/json"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("global limit=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
}
