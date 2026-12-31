package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type fakeVerifier struct {
	id  oidc.Identity
	err error
}

func (f fakeVerifier) Verify(context.Context, string) (oidc.Identity, error) { return f.id, f.err }

type fakeStore struct {
	counted              []Counted
	mu                   sync.Mutex
	nonces               map[string]time.Time
	records, afterCursor []RunRecord
	listErr, recordsErr  error
	lists, attemptReads  int
	hydrated             []int64
	next                 string
	repo                 Repository
	rec                  RunRecord
	missing              bool
	published, withdrawn bool
	lookups              int
	err                  error
}

func (f *fakeStore) Lookup(context.Context, string) (Repository, error) {
	f.lookups++
	if f.missing {
		return Repository{}, ErrNotFound
	}
	return f.repo, f.err
}

func (f *fakeStore) Publish(_ context.Context, _ string, r Repository, v RunRecord) error {
	f.published = true
	f.repo = r
	f.rec = v
	return f.err
}

func (f *fakeStore) List(_ context.Context, _ Repository, before string, limit int) ([]RunRecord, string, error) {
	f.lists++
	if f.listErr != nil {
		return nil, "", f.listErr
	}
	if f.err != nil {
		return nil, "", f.err
	}
	rows := f.records
	if before != "" && f.afterCursor != nil {
		rows = f.afterCursor
	}
	if rows == nil {
		return []RunRecord{f.rec}, "", nil
	}
	return rows[:min(len(rows), limit)], f.next, nil
}

func (f *fakeStore) history() []RunRecord {
	if f.records != nil {
		return f.records
	}
	return []RunRecord{f.rec}
}

func (f *fakeStore) Attempts(_ context.Context, repo Repository) (string, []RunRecord, error) {
	f.attemptReads++
	if repo != f.repo {
		return "", nil, ErrNotFound
	}
	records := f.history()
	index := make([]RunRecord, len(records))
	copy(index, records)
	for i := range index {
		index[i].Commands = nil
	}
	return "generation", index, f.err
}

func (f *fakeStore) Records(_ context.Context, repo Repository, generation string, selected []RunRecord) ([]RunRecord, error) {
	if repo != f.repo || generation != "generation" {
		return nil, ErrNotFound
	}
	if f.recordsErr != nil {
		return nil, f.recordsErr
	}
	records := f.history()
	rows := make([]RunRecord, len(selected))
	for i, want := range selected {
		f.hydrated = append(f.hydrated, want.Run.ID)
		for j := range records {
			if records[j].Run.ID == want.Run.ID && records[j].Run.Attempt == want.Run.Attempt {
				rows[i] = records[j]
				break
			}
		}
		if rows[i].Run.ID == 0 {
			return nil, ErrHistoryChanged
		}
	}
	return rows, nil
}

func (f *fakeStore) Get(context.Context, Repository, int64, int64) (RunRecord, error) {
	return f.rec, f.err
}
func (f *fakeStore) Withdraw(context.Context, Repository) error { f.withdrawn = true; return f.err }

func (f *fakeStore) RememberLogin(_ context.Context, nonce string, expiry time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	if f.nonces == nil {
		f.nonces = make(map[string]time.Time)
	}
	if _, exists := f.nonces[nonce]; exists {
		return errors.New("duplicate")
	}
	f.nonces[nonce] = expiry
	return nil
}

func (f *fakeStore) ConsumeLogin(_ context.Context, nonce string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	expiry, ok := f.nonces[nonce]
	delete(f.nonces, nonce)
	return ok && expiry.After(time.Now()), nil
}

type fakeGitHub struct {
	mu                           sync.Mutex
	recent                       githubHistory
	historyPages                 map[string]githubHistory
	historyErrors                map[string]error
	historyCalls                 []string
	workflowRuns                 []githubRun
	workflowErr                  error
	workflowQueries              [][2]int64
	runs                         map[string]githubRun
	runErrors                    map[string]error
	runCalls                     []string
	repo                         githubRepo
	wrapper, source              githubRun
	err, errorActions, errorUser error
	errorJobs                    error
	actionsToken                 string
	calls                        int
}

func (f *fakeGitHub) Installation(context.Context, string, string) (string, githubRepo, error) {
	f.calls++
	return "3:token", f.repo, f.err
}

func (f *fakeGitHub) Run(_ context.Context, _ string, token string, id, attempt int64) (githubRun, error) {
	if f.actionsToken != "" && token != f.actionsToken {
		return githubRun{}, errDenied
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fmt.Sprintf("%d/%d", id, attempt)
	f.runCalls = append(f.runCalls, key)
	if err := f.runErrors[key]; err != nil {
		return githubRun{}, err
	}
	if run, ok := f.runs[key]; ok {
		return run, nil
	}
	if f.errorActions != nil {
		return githubRun{}, f.errorActions
	}
	if id == 99 {
		return f.wrapper, nil
	}
	return f.source, nil
}

func (f *fakeGitHub) History(_ context.Context, _, _, token, cursor string) (githubHistory, error) {
	f.historyCalls = append(f.historyCalls, cursor)
	if f.actionsToken != "" && token != f.actionsToken {
		return githubHistory{}, errDenied
	}
	if f.errorActions != nil {
		return githubHistory{}, f.errorActions
	}
	if cursor == "" {
		return f.recent, nil
	}
	if err := f.historyErrors[cursor]; err != nil {
		return githubHistory{}, err
	}
	if page, ok := f.historyPages[cursor]; ok {
		return page, nil
	}
	return githubHistory{}, errDenied
}

func (f *fakeGitHub) WorkflowRuns(_ context.Context, _ string, token string, workflow, through int64) ([]githubRun, error) {
	if f.actionsToken != "" && token != f.actionsToken {
		return nil, errDenied
	}
	f.workflowQueries = append(f.workflowQueries, [2]int64{workflow, through})
	return f.workflowRuns, f.workflowErr
}

func (f *fakeGitHub) Jobs(_ context.Context, _ string, token string, _, _ int64) error {
	if f.actionsToken != "" && token != f.actionsToken {
		return errDenied
	}
	return f.errorJobs
}
func (f *fakeGitHub) User(context.Context, string) (int64, error) { return 5, f.errorUser }
func (f *fakeGitHub) Exchange(context.Context, string, string) (string, time.Time, error) {
	return "user-token", time.Now().Add(time.Hour), f.err
}

func fixture(t *testing.T) (*Handler, *fakeStore, *fakeGitHub, oidc.Identity) {
	t.Helper()
	return reportFixture(t, map[string]struct{}{"2": {}, "7": {}}, nil)
}

func pairedFixture(t *testing.T) (*Handler, *fakeStore, *fakeGitHub, oidc.Identity) {
	t.Helper()
	h, s, g, id := reportFixture(t, map[string]struct{}{"7": {}}, map[string]string{"1": "2"})
	id.Visibility, g.repo.Visibility = "private", "private"
	s.repo.Mode, s.repo.Visibility, s.rec.Mode = "private", "private", "private"
	h.Verifier = fakeVerifier{id: id}
	return h, s, g, id
}

func reportFixture(t *testing.T, owners map[string]struct{}, repositories map[string]string) (*Handler, *fakeStore, *fakeGitHub, oidc.Identity) {
	t.Helper()
	raw, err := os.ReadFile("../../schema/hosted-run-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := DecodeRun(raw)
	if err != nil {
		t.Fatal(err)
	}
	rec.Mode = "public"
	s := &fakeStore{repo: Repository{ID: "1", OwnerID: "2", InstallationID: "3", Mode: "public", Visibility: "public"}, rec: rec}
	branch := "main"
	g := &fakeGitHub{repo: githubRepo{ID: 1, Visibility: "public", DefaultBranch: "main"}, wrapper: githubRun{ID: 99, Attempt: 1, HeadSHA: strings.Repeat("a", 40), Event: "workflow_run", Path: ".github/workflows/stoop-report.yml", Branch: &branch}, source: githubRun{ID: rec.Run.ID, Attempt: rec.Run.Attempt, HeadSHA: rec.Run.HeadSHA}}
	g.repo.Owner.ID = 2
	h, err := NewHandler(s, nil, g, bytes.Repeat([]byte{1}, 32), "client", owners, repositories, true, true)
	if err != nil {
		t.Fatal(err)
	}
	id := oidc.Identity{Repository: "example/project", RepositoryID: "1", OwnerID: "2", Visibility: "public", Ref: "refs/heads/main", EventName: "workflow_run", WorkflowRef: "example/project/.github/workflows/stoop-report.yml@refs/heads/main", RunID: "99", RunAttempt: "1", SHA: strings.Repeat("a", 40)}
	h.Verifier = fakeVerifier{id: id}
	return h, s, g, id
}

func request(h http.Handler, method, path string, body io.Reader, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, body)
	if method == "POST" && path == "/v1/runs" {
		r.Header.Set("Authorization", "Bearer token")
	}
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPairedReportAccess(t *testing.T) {
	h, s, g, id := pairedFixture(t)
	raw, err := json.Marshal(s.rec)
	if err != nil {
		t.Fatal(err)
	}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 204 || !s.published || s.repo.Mode != "private" || s.repo.Visibility != "private" {
		t.Fatalf("private publish: %d", w.Code)
	}
	g.actionsToken = "user"
	cookie := userCookie(t, h)
	detail := fmt.Sprintf("/example/project/runs/%d/attempts/%d", s.rec.Run.ID, s.rec.Run.Attempt)
	for _, path := range []string{"/example/project", "/example/project/data.json", detail, detail + "/data.json"} {
		want := http.StatusFound
		if path == "/example/project" {
			want = http.StatusOK
		} else if strings.HasSuffix(path, ".json") {
			want = http.StatusUnauthorized
		}
		if w := request(h, "GET", path, nil, nil); w.Code != want {
			t.Fatalf("signed out %s: %d", path, w.Code)
		}
		w := request(h, "GET", path, nil, cookie)
		if w.Code != 200 {
			t.Fatalf("signed in %s: %d", path, w.Code)
		}
		if strings.HasSuffix(path, ".json") {
			var data historyData
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Mode != "private" || len(data.Rows) != 1 || data.Rows[0].Run.ID != s.rec.Run.ID {
				t.Fatalf("missing private run on %s", path)
			}
		}
		g.errorActions = errDenied
		want = http.StatusNotFound
		if path == "/example/project" {
			want = http.StatusOK
		}
		if w := request(h, "GET", path, nil, cookie); w.Code != want {
			t.Fatalf("revoked Actions access %s: %d", path, w.Code)
		}
		g.errorActions = nil
	}
	g.errorJobs = errDenied
	if w := request(h, "GET", detail, nil, cookie); w.Code != 404 {
		t.Fatalf("denied jobs access: %d", w.Code)
	}
	g.errorJobs = nil
	s.rec.Mode = "public"
	if w := request(h, "GET", detail+"/data.json", nil, cookie); w.Code != 404 {
		t.Fatalf("replayed public record: %d", w.Code)
	}
	s.rec.Mode = "private"
	g.actionsToken = ""
	s.published = false
	h.PublishAccepted, h.ViewsAccepted = false, false
	calls := g.calls
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 410 || s.published {
		t.Fatal("disabled publication accepted")
	}
	if w := request(h, "GET", detail, nil, cookie); w.Code != 410 || g.calls != calls {
		t.Fatal("disabled routes reached GitHub or served history")
	}
	h.PublishAccepted, h.ViewsAccepted = true, true
	delete(h.Repositories, id.RepositoryID)
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 || s.published {
		t.Fatal("removed pair allowed another publication")
	}
	if w := request(h, "GET", detail, nil, cookie); w.Code != 404 || g.calls != calls || s.withdrawn {
		t.Fatal("removed pair served history, reached GitHub or changed the store")
	}
}

func TestUnpinnedReportKeepsOwnerAccess(t *testing.T) {
	h, s, _, _ := reportFixture(t, map[string]struct{}{"2": {}}, map[string]string{"8": "1"})
	raw, err := json.Marshal(s.rec)
	if err != nil {
		t.Fatal(err)
	}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 204 || !s.published {
		t.Fatalf("listed owner could not publish a public report: %d", w.Code)
	}
	if w := request(h, "GET", "/example/project/data.json", nil, nil); w.Code != 200 {
		t.Fatalf("public report required sign-in: %d", w.Code)
	}
}

func TestPairedReportScope(t *testing.T) {
	for _, tc := range []struct {
		name, owner, repo, visibility, mode string
	}{
		{"sibling", "2", "8", "private", "private"},
		{"different owner", "8", "1", "private", "private"},
		{"swapped IDs", "1", "2", "private", "private"},
		{"transferred to listed owner", "7", "1", "private", "private"},
		{"public under listed owner", "7", "1", "public", "public"},
		{"public repository", "2", "1", "public", "private"},
		{"internal repository", "2", "1", "internal", "private"},
		{"unknown visibility", "2", "1", "unknown", "private"},
		{"public report", "2", "1", "private", "public"},
		{"previous public report", "2", "1", "public", "public"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s, g, id := pairedFixture(t)
			id.OwnerID, id.RepositoryID, id.Visibility = tc.owner, tc.repo, tc.visibility
			h.Verifier = fakeVerifier{id: id}
			s.repo.OwnerID, s.repo.ID, s.repo.Visibility = tc.owner, tc.repo, tc.visibility
			s.repo.Mode, s.rec.Mode = tc.mode, tc.mode
			raw, err := json.Marshal(s.rec)
			if err != nil {
				t.Fatal(err)
			}
			body := bytes.NewReader(raw)
			if w := request(h, "POST", "/v1/runs", body, nil); w.Code != 403 || w.Body.String() != "Forbidden\n" || s.published {
				t.Fatalf("out-of-scope publication: %d", w.Code)
			}
			if tc.mode == "private" && body.Len() != len(raw) {
				t.Fatal("read the body before rejecting the identity")
			}
			const path = "/example/project/data.json"
			if w := request(h, "GET", path, nil, nil); w.Code != 401 || w.Body.String() != "Unauthorized\n" {
				t.Fatalf("signed-out history: %d", w.Code)
			}
			if w := request(h, "GET", path, nil, userCookie(t, h)); w.Code != 404 || w.Body.String() != "Not Found\n" || g.calls != 0 || s.withdrawn {
				t.Fatalf("signed-in history: %d, GitHub calls: %d", w.Code, g.calls)
			}
		})
	}
}

func TestPairedReportLiveChecks(t *testing.T) {
	for _, tc := range []struct {
		name, visibility string
		owner            int64
		installationErr  error
	}{
		{"became public", "public", 2, nil},
		{"became internal", "internal", 2, nil},
		{"transferred", "private", 7, nil},
		{"uninstalled", "private", 2, errGitHubNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s, g, _ := pairedFixture(t)
			g.repo.Visibility, g.repo.Owner.ID, g.err = tc.visibility, tc.owner, tc.installationErr
			raw, err := json.Marshal(s.rec)
			if err != nil {
				t.Fatal(err)
			}
			if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 || s.published {
				t.Fatalf("stale identity published: %d", w.Code)
			}
			w := request(h, "GET", "/example/project/data.json", nil, userCookie(t, h))
			if w.Code != 404 || s.withdrawn != (tc.installationErr == errGitHubNotFound) {
				t.Fatalf("stale history: %d, withdrawn: %t", w.Code, s.withdrawn)
			}
		})
	}
}

func TestLargeReportBatchKeepsPublishingAndPrivateReadsAvailable(t *testing.T) {
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	rec := s.rec
	for i := range 201 {
		rec.Run.ID = int64(1000 + i)
		g.source.ID = rec.Run.ID
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 204 || s.rec.Run.ID != rec.Run.ID {
			t.Fatalf("publish %d: status %d, stored run %d", i, w.Code, s.rec.Run.ID)
		}
		if w := request(h, "GET", "/example/project/data.json", nil, cookie); w.Code != 200 {
			t.Fatalf("signed view %d: %d", i, w.Code)
		}
	}
	if w := request(h, "GET", "/example/project/data.json", nil, nil); w.Code != 401 {
		t.Fatalf("private history without a session: %d", w.Code)
	}
}

func TestAnonymousViewBudgetDoesNotBlockPublisher(t *testing.T) {
	h, s, _, _ := fixture(t)
	h.limits = map[string]window{"1": {start: time.Now(), count: 200}}
	if w := request(h, "GET", "/example/project/data.json", nil, nil); w.Code != 429 {
		t.Fatalf("anonymous view: %d", w.Code)
	}
	raw, err := json.Marshal(s.rec)
	if err != nil {
		t.Fatal(err)
	}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 204 || !s.published {
		t.Fatalf("publish with public reads throttled: %d", w.Code)
	}
}

func TestPublishChecks(t *testing.T) {
	h, s, g, id := fixture(t)
	raw, _ := json.Marshal(s.rec)
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 204 || !s.published {
		t.Fatalf("publish: %d %s", w.Code, w.Body.String())
	}
	s.published = false
	// A different owner, even one with the same numeric ID as this repo, cannot authorize it.
	h.Owners = map[string]struct{}{id.RepositoryID: {}}
	body := bytes.NewReader(raw)
	calls := g.calls
	if w := request(h, "POST", "/v1/runs", body, nil); w.Code != 403 || s.published || g.calls != calls || body.Len() != len(raw) {
		t.Fatal("unapproved owner was not rejected before reading the body or contacting GitHub")
	}
	h.Owners = map[string]struct{}{id.OwnerID: {}}
	g.repo.Owner.ID = 7
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 || s.published {
		t.Fatal("transferred repository accepted")
	}
	g.repo.Owner.ID = 2
	h.Verifier = fakeVerifier{err: oidc.ErrInvalid}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 401 || s.published {
		t.Fatal("invalid token accepted")
	}
	id.EventName = "push"
	h.Verifier = fakeVerifier{id: id}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 || s.published {
		t.Fatal("untrusted workflow accepted")
	}
	id.EventName = "workflow_run"
	id.JobWorkflowRef = "example/project/.github/workflows/other.yml@refs/heads/main"
	h.Verifier = fakeVerifier{id: id}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 || s.published {
		t.Fatal("untrusted job workflow accepted")
	}
	id.JobWorkflowRef = ""
	id.Visibility = "private"
	h.Verifier = fakeVerifier{id: id}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 {
		t.Fatal("private public claim accepted")
	}
	id.Visibility = ""
	h.Verifier = fakeVerifier{id: id}
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 {
		t.Fatal("missing visibility accepted")
	}
	id.Visibility = "public"
	h.Verifier = fakeVerifier{id: id}
	g.wrapper.Branch = new(string)
	*g.wrapper.Branch = "other"
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 {
		t.Fatal("non-default wrapper accepted")
	}
	*g.wrapper.Branch = "main"
	g.source.HeadSHA = strings.Repeat("b", 40)
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 422 {
		t.Fatal("wrong run sha accepted")
	}
	g.source.HeadSHA = s.rec.Run.HeadSHA
	g.err = errDenied
	if w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil); w.Code != 403 {
		t.Fatal("uninstalled app accepted")
	}
	g.err = nil
	if w := request(h, "POST", "/v1/runs", strings.NewReader(`{"v":1,"v":1}`), nil); w.Code != 400 {
		t.Fatal("bad schema accepted")
	}
	h.PublishAccepted = false
	if w := request(h, "POST", "/v1/runs", nil, nil); w.Code != 410 {
		t.Fatal("switch ignored")
	}
}

func TestPublishRunnerRateUsesRepositoryVisibility(t *testing.T) {
	for _, tc := range []struct {
		visibility string
		rate       int64
		status     int
	}{
		{"public", 0, 204},
		{"public", 6000, 400},
		{"private", 6000, 204},
		{"private", 0, 400},
		{"internal", 6000, 204},
		{"internal", 0, 400},
	} {
		h, s, g, id := fixture(t)
		id.Visibility, g.repo.Visibility = tc.visibility, tc.visibility
		h.Verifier = fakeVerifier{id: id}
		rec := s.rec
		// A private report can describe either a public or a private repository.
		rec.V, rec.Mode = 2, "private"
		rec.Comparison = &Comparison{WithoutMS: 9000, WithMS: 2000, Matched: 1}
		rec.Cost = &Cost{Rates: "stoop-rates/2", PricedMS: 7000, USDMicros: tc.rate * 7000 / 60000, ProjectedUnpricedMS: 9000}
		rec.Breakdown = &Breakdown{
			Jobs:    JobOutcomes{Mixed: 1, NotLaunched: 1, Other: 1},
			Classes: []RateClass{{Class: "github-linux-x64", USDMicrosPerMinute: tc.rate, RealizedMS: 7000, USDMicros: rec.Cost.USDMicros}},
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil)
		if w.Code != tc.status || s.published != (tc.status == 204) {
			t.Fatalf("%s at %d: status %d, published %t", tc.visibility, tc.rate, w.Code, s.published)
		}
	}
}

func TestPublishBadgeSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, s, g, id := fixture(t)
		id.Visibility, g.repo.Visibility = "private", "private"
		h.Verifier = fakeVerifier{id: id}
		rec, err := DecodeRun(sampleV2(t))
		if err != nil {
			t.Fatal(err)
		}
		rec.Run = s.rec.Run
		now := time.Now().Unix()
		rec.Run.StartedAt, rec.Run.UpdatedAt = now-86400, now-86300
		for _, tc := range []struct {
			offset int64
			want   int
		}{{-301, 400}, {61, 400}, {-300, 204}, {60, 204}, {0, 204}} {
			rec.BadgeSnapshot = &BadgeSnapshot{AsOf: now + tc.offset, Jobs: 20, NetSavedMS: -300}
			raw, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			s.published = false
			calls := g.calls
			w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil)
			if w.Code != tc.want || s.published != (tc.want == 204) || (tc.want == 400 && g.calls != calls) {
				t.Fatalf("offset %d: status=%d published=%t", tc.offset, w.Code, s.published)
			}
		}
		// The observation has aged past the publish window on both read paths.
		time.Sleep(24 * time.Hour)
		g.actionsToken = "user"
		cookie := userCookie(t, h)
		detail := fmt.Sprintf("/example/project/runs/%d/attempts/%d/data.json", rec.Run.ID, rec.Run.Attempt)
		for _, path := range []string{"/example/project/data.json", detail} {
			if w := request(h, "GET", path, nil, nil); w.Code != 401 || strings.Contains(w.Body.String(), "badge_snapshot") {
				t.Fatalf("%s: exposed private snapshot without a session", path)
			}
			w := request(h, "GET", path, nil, cookie)
			var data historyData
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Rows) != 1 {
				t.Fatalf("%s: expected one stored attempt, status=%d", path, w.Code)
			}
			if !reflect.DeepEqual(data.Rows[0].RunRecord, rec) {
				t.Fatalf("%s: stored snapshot or original run changed", path)
			}
			if _, err := dashboardDecode(data); err != nil {
				t.Fatalf("%s: presenter rejected stored snapshot: %v", path, err)
			}
			g.errorActions = errDenied
			if w := request(h, "GET", path, nil, cookie); w.Code != 404 {
				t.Fatalf("%s: revoked Actions access returned %d", path, w.Code)
			}
			g.errorActions = nil
		}
	})
}

func TestPublicationModeAndVisibility(t *testing.T) {
	for _, tc := range []struct {
		name                                   string
		ownerID, repoID                        int64
		mode, signedVisibility, liveVisibility string
		want                                   int
	}{
		{"public", 2, 1, "public", "public", "public", 204},
		{"another repo same owner", 2, 18, "private", "private", "private", 204},
		{"second owner", 7, 19, "public", "public", "public", 204},
		{"private mode on public", 2, 1, "private", "public", "public", 204},
		{"public mode on private", 2, 18, "public", "private", "private", 403},
		{"private signed public live", 2, 1, "public", "private", "public", 403},
		{"public signed private live", 2, 18, "private", "public", "private", 403},
		{"public became private", 2, 1, "public", "public", "private", 403},
		{"private became public", 2, 18, "private", "private", "public", 403},
		{"private mode on internal", 2, 18, "private", "internal", "internal", 204},
		{"public mode on internal", 2, 18, "public", "internal", "internal", 403},
		{"unknown signed visibility", 2, 18, "private", "unknown", "unknown", 403},
		{"unknown live visibility", 2, 18, "private", "private", "", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s, g, id := fixture(t)
			id.RepositoryID = strconv.FormatInt(tc.repoID, 10)
			id.OwnerID = strconv.FormatInt(tc.ownerID, 10)
			id.Visibility = tc.signedVisibility
			h.Verifier = fakeVerifier{id: id}
			g.repo.ID, g.repo.Owner.ID = tc.repoID, tc.ownerID
			g.repo.Visibility = tc.liveVisibility
			rec := s.rec
			rec.Mode = tc.mode
			raw, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			w := request(h, "POST", "/v1/runs", bytes.NewReader(raw), nil)
			if w.Code != tc.want || s.published != (tc.want == 204) {
				t.Fatalf("status=%d published=%t", w.Code, s.published)
			}
			if s.published {
				if s.repo.ID != id.RepositoryID || s.repo.OwnerID != id.OwnerID || s.repo.Mode != tc.mode || s.repo.Visibility != tc.liveVisibility {
					t.Fatalf("wrong publication identity: %+v", s.repo)
				}
				path := "/example/project/data.json"
				var cookie *http.Cookie
				if tc.mode == "private" {
					if w := request(h, "GET", path, nil, nil); w.Code != 401 {
						t.Fatalf("signed out private history: %d", w.Code)
					}
					cookie = userCookie(t, h)
					g.actionsToken = "user"
				}
				w := request(h, "GET", path, nil, cookie)
				var data historyData
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Mode != tc.mode || len(data.Rows) != 1 || data.Rows[0].Run.ID != rec.Run.ID {
					t.Fatalf("published history: %d %s", w.Code, w.Body.String())
				}
			}
		})
	}
}

func userCookie(t *testing.T, h *Handler) *http.Cookie {
	t.Helper()
	value, err := h.Sessions.seal(sessionData{Kind: "session", UserID: 5, Token: "user", Expiry: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "__session", Value: value}
}

func TestViewModeAndVisibility(t *testing.T) {
	for _, tc := range []struct {
		name, mode, stored, live, record string
	}{
		{"private became public", "private", "private", "public", "private"},
		{"stored public on private", "public", "private", "public", "public"},
		{"stored public on internal", "public", "internal", "internal", "public"},
		{"private changed to internal", "private", "private", "internal", "private"},
		{"internal changed to public", "private", "internal", "public", "private"},
		{"unknown mode", "internal", "internal", "internal", "internal"},
		{"stale private record", "public", "public", "public", "private"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s, g, _ := fixture(t)
			s.repo.Mode, s.repo.Visibility, s.rec.Mode = tc.mode, tc.stored, tc.record
			g.repo.Visibility = tc.live
			cookie := userCookie(t, h)
			run := fmt.Sprintf("/example/project/runs/%d/attempts/%d", s.rec.Run.ID, s.rec.Run.Attempt)
			for _, path := range []string{"/example/project", "/example/project/data.json", run, run + "/data.json"} {
				if tc.mode == "private" {
					expected := http.StatusFound
					if path == "/example/project" {
						expected = http.StatusOK
					} else if strings.HasSuffix(path, "/data.json") {
						expected = http.StatusUnauthorized
					}
					if w := request(h, "GET", path, nil, nil); w.Code != expected {
						t.Fatalf("%s signed out: %d", path, w.Code)
					}
				}
				w := request(h, "GET", path, nil, cookie)
				if path == "/example/project" {
					if w.Code != 200 || !strings.Contains(w.Body.String(), "/auth/login?return=") {
						t.Fatalf("%s signed in: %d", path, w.Code)
					}
				} else if w.Code != 404 || w.Body.String() != "Not Found\n" {
					t.Fatalf("%s signed in: %d %s", path, w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestViewAccessAndWithdrawal(t *testing.T) {
	h, s, g, _ := fixture(t)
	path := "/example/project/data.json"
	w := request(h, "GET", path, nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "stoop.hosted.history/1") {
		t.Fatalf("public %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable")
	}
	delete(h.Owners, s.repo.OwnerID)
	if w = request(h, "GET", path, nil, nil); w.Code != 401 {
		t.Fatal("removed owner exposed")
	}
	h.Owners[s.repo.OwnerID] = struct{}{}
	g.repo.Visibility = "private"
	w = request(h, "GET", path, nil, nil)
	if w.Code != 404 || !s.withdrawn {
		t.Fatal("visibility change retained public access")
	}
	g.repo.ID = 2
	g.repo.Visibility = "private"
	s.repo.ID = "2"
	s.repo.Visibility = "private"
	s.repo.Mode, s.rec.Mode = "private", "private"
	g.actionsToken = "user"
	if w = request(h, "GET", path, nil, nil); w.Code != 401 {
		t.Fatal("private without session")
	}
	s.missing = true
	if other := request(h, "GET", path, nil, nil); other.Code != w.Code || other.Body.String() != w.Body.String() {
		t.Fatal("lookup distinguishes private")
	}
	s.missing = false
	cookie := userCookie(t, h)
	if w = request(h, "GET", path, nil, cookie); w.Code != 200 {
		t.Fatalf("private authorized %d %s", w.Code, w.Body.String())
	}
	g.errorActions = errDenied
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatal("revoked actions access exposed records")
	}
	g.errorActions = errUnauthorized
	if w = request(h, "GET", path, nil, cookie); w.Code != 401 || len(w.Result().Cookies()) == 0 {
		t.Fatal("expired user token not cleared")
	}
	g.errorActions = nil
	s.withdrawn = false
	for _, temporary := range []error{errGitHubQuota, errGitHubTransient} {
		g.errorUser = temporary
		for _, route := range []string{path, "/example/project", fmt.Sprintf("/example/project/runs/%d/attempts/%d/data.json", s.rec.Run.ID, s.rec.Run.Attempt)} {
			w = request(h, "GET", route, nil, cookie)
			if w.Code != 503 || w.Body.String() != "Service Unavailable\n" || len(w.Result().Cookies()) != 0 || s.withdrawn {
				t.Fatalf("temporary identity check on %s: %d", route, w.Code)
			}
		}
	}
	g.errorUser = errDenied
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatal("denied identity exposed records")
	}
	g.errorUser = errUnauthorized
	if w = request(h, "GET", path, nil, cookie); w.Code != 401 {
		t.Fatal("expired identity did not require login")
	}
	s.missing = true
	if other := request(h, "GET", path, nil, cookie); other.Code != w.Code || other.Body.String() != w.Body.String() || fmt.Sprint(other.Result().Cookies()) != fmt.Sprint(w.Result().Cookies()) {
		t.Fatalf("a revoked session tells stored from missing: %d %v", other.Code, other.Result().Cookies())
	}
	s.missing = false
	g.errorUser = nil
	g.repo.ID = 7
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatal("repository transfer accepted")
	}
	g.repo.ID = 2
	g.repo.Owner.ID = 7
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatal("transferred history exposed to another admitted owner")
	}
	g.repo.Owner.ID = 2
	s.repo.InstallationID = "9"
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatal("different installation accepted")
	}
	s.repo.InstallationID = "3"
	g.err = errGitHubNotFound
	s.withdrawn = false
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 || !s.withdrawn {
		t.Fatal("uninstalled app was not withdrawn")
	}
	g.err = errDenied
	s.withdrawn = false
	if w = request(h, "GET", path, nil, cookie); w.Code != 404 || s.withdrawn {
		t.Fatal("transient app failure changed stored data")
	}
	g.err = nil
	s.err = errors.New("failure")
	if w = request(h, "GET", path, nil, cookie); w.Code != 503 {
		t.Fatal("store errors misreported")
	}
}

func TestRunViewChecksJobs(t *testing.T) {
	h, s, g, _ := fixture(t)
	s.repo.ID = "2"
	s.repo.Mode, s.rec.Mode = "private", "private"
	s.repo.Visibility = "private"
	g.repo.ID = 2
	g.repo.Visibility = "private"
	g.actionsToken = "user"
	cookie := userCookie(t, h)
	path := fmt.Sprintf("/example/project/runs/%d/attempts/%d/data.json", s.rec.Run.ID, s.rec.Run.Attempt)
	if w := request(h, "GET", path, nil, cookie); w.Code != 200 {
		t.Fatalf("authorized run: %d", w.Code)
	}
	g.errorJobs = errDenied
	if w := request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatalf("jobs denied: %d", w.Code)
	}
}

func TestHistoryLabelsMatchAttemptsAndBoundPage(t *testing.T) {
	h, s, g, _ := fixture(t)
	var rows []RunRecord
	for i := int64(0); i < 25; i++ {
		r := s.rec
		r.Run.ID = 1000 + i
		rows = append(rows, r)
	}
	s.records, s.next = rows, "next"
	branch, workflow := "older-branch", "older-workflow"
	g.runs = make(map[string]githubRun)
	for _, r := range rows {
		g.runs[fmt.Sprintf("%d/%d", r.Run.ID, r.Run.Attempt)] = githubRun{
			ID: r.Run.ID, Attempt: r.Run.Attempt, HeadSHA: r.Run.HeadSHA, Branch: &branch, Name: &workflow,
		}
	}
	// A matching run with the wrong SHA must never supply its name.
	bad := g.runs["1000/1"]
	bad.HeadSHA = strings.Repeat("f", 40)
	g.recent.Runs = []githubRun{bad, g.runs["1001/1"]}
	w := request(h, "GET", "/example/project/data.json?before=valid", nil, nil)
	if w.Code != 200 {
		t.Fatalf("history: %d %s", w.Code, w.Body.String())
	}
	var data historyData
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Rows) != 20 || data.Next == nil || *data.Next != "next" {
		t.Fatalf("unexpected pagination: %+v", data)
	}
	if data.Rows[0].Branch == nil || *data.Rows[0].Branch != branch || data.Rows[0].Workflow == nil || *data.Rows[0].Workflow != workflow {
		t.Fatalf("older run labels missing: %+v", data.Rows[0])
	}
	g.mu.Lock()
	calls := append([]string(nil), g.runCalls...)
	g.mu.Unlock()
	if len(calls) != 19 {
		t.Fatalf("expected at most one bounded lookup per missing page item: %v", calls)
	}
	// A direct lookup with the wrong SHA yields no names, never mismatched labels.
	g.runs["1000/1"] = bad
	w = request(h, "GET", "/example/project/data.json", nil, nil)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if data.Rows[0].Branch != nil || data.Rows[0].Workflow != nil {
		t.Fatal("labels attached to wrong SHA")
	}
}

func populateReport(s *fakeStore, g *fakeGitHub, count int) {
	g.runs = make(map[string]githubRun)
	s.records = make([]RunRecord, count)
	for i := range s.records {
		rec := s.rec
		rec.V = 2
		rec.Run.ID = 1001 + int64(i)
		rec.Run.StartedAt += int64(i)
		rec.Run.UpdatedAt += int64(i)
		rec.Comparison = &Comparison{WithoutMS: 9000, WithMS: 2000, Matched: 1}
		rec.Cost = &Cost{Rates: "stoop-rates/1", PricedMS: 7000, USDMicros: 10 * int64(count-i), ProjectedUnpricedMS: 9000}
		rec.Commands = []Command{{Cmd: fmt.Sprintf("%032x", rec.Run.ID), Decision: "skip"}}
		s.records[i] = rec
		branch, workflow := fmt.Sprintf("topic/%d", rec.Run.ID), fmt.Sprintf("Build %d", rec.Run.ID)
		g.runs[reportLabelKey(&rec.Run)] = githubRun{
			ID: rec.Run.ID, Attempt: rec.Run.Attempt, HeadSHA: rec.Run.HeadSHA,
			Branch: &branch, Name: &workflow,
		}
	}
}

func readReportResponse(t *testing.T, w *httptest.ResponseRecorder) reportView {
	t.Helper()
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("report status %d, headers %v", w.Code, w.Header())
	}
	body := w.Body.String()
	if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		_, _, body = dashboardInline(t, body)
	}
	var view reportView
	if err := json.Unmarshal([]byte(body), &view); err != nil {
		t.Fatal(err)
	}
	if view.Schema != "stoop.hosted.history/2" || view.Repo != "example/project" || view.Rows == nil {
		t.Fatalf("unexpected report: %s for %q, rows missing: %t", view.Schema, view.Repo, view.Rows == nil)
	}
	return view
}

func TestReportFetchesPageLabelsTogetherAfterCheckingAccess(t *testing.T) {
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	g.actionsToken = "user"
	populateReport(s, g, 41)
	for _, rec := range s.records {
		row := g.runs[reportLabelKey(&rec.Run)]
		row.WorkflowID = rec.Run.WorkflowID
		g.workflowRuns = append(g.workflowRuns, row)
	}
	const route = "/example/project/data.json?view=report&page=2"
	g.errorActions = errDenied
	if w := request(h, "GET", route, nil, cookie); w.Code != 404 || len(g.workflowQueries) != 0 {
		t.Fatal("read a workflow without repository Actions access")
	}
	g.errorActions = nil
	view := readReportResponse(t, request(h, "GET", route, nil, cookie))
	newest := s.records[20].Run
	if len(g.workflowQueries) != 1 || g.workflowQueries[0] != [2]int64{newest.WorkflowID, newest.StartedAt} ||
		len(g.runCalls) != 0 || len(view.Rows) != 20 || view.Summary.Labeled != 0 {
		t.Fatalf("queries %v, direct calls %v, labels in aggregate %d", g.workflowQueries, g.runCalls, view.Summary.Labeled)
	}
	for _, row := range view.Rows {
		if row.Branch == nil || *row.Branch != fmt.Sprintf("topic/%d", row.Run.ID) {
			t.Fatalf("wrong label for run %d", row.Run.ID)
		}
	}
	// A different commit, workflow or attempt is not the requested row.
	g.workflowRuns[1].HeadSHA = strings.Repeat("e", 40)
	g.workflowRuns[2].WorkflowID++
	g.workflowRuns[3].Attempt++
	second := readReportResponse(t, request(h, "GET", route, nil, cookie))
	if len(g.runCalls) != 3 || !reflect.DeepEqual(view, second) {
		t.Fatalf("unexpected fallback labels or calls: %v", g.runCalls)
	}
	g.workflowErr = errDenied
	if w := request(h, "GET", route, nil, cookie); w.Code != 404 || len(g.runCalls) != 3 {
		t.Fatal("workflow denial fell back to individual reads")
	}
	g.workflowErr, g.runCalls = errGitHubNotFound, nil
	fallback := readReportResponse(t, request(h, "GET", route, nil, cookie))
	if len(g.runCalls) != 20 || !reflect.DeepEqual(view, fallback) {
		t.Fatal("a removed workflow lost its retained attempts")
	}
}

func TestHistoryInterruptionOptIn(t *testing.T) {
	h, s, g, _ := fixture(t)
	populateReport(s, g, 1)
	r := &s.records[0]
	r.Run.Conclusion = "cancelled"
	r.Totals.Partial = 1
	r.Totals.Jobs++
	r.Savings = Savings{Unknown: 1}
	r.Comparison, r.Cost, r.V = nil, nil, 1
	const path = "/example/project/data.json?view=report"
	old := request(h, "GET", path+"&gaps=1", nil, nil)
	if strings.Contains(old.Body.String(), `"interrupted`) || readReportResponse(t, old).Summary.All.Gappy != 1 {
		t.Fatal("an open history/2 dashboard must retain its exact shape and gap count")
	}
	head := map[string]string{"X-Stoop-Coverage": "interruptions"}
	current := readReportResponse(t, requestWithHeader(h, path, nil, head))
	if current.Summary.All.InterruptionCounts == nil || current.Summary.All.Interrupted != 1 || current.Summary.All.Gappy != 0 {
		t.Fatal("interruption count missing after opt-in")
	}
	if got := readReportResponse(t, requestWithHeader(h, path+"&gaps=1", nil, head)); got.Summary.All.Runs != 0 {
		t.Fatal("new dashboard included interruption in the gaps filter")
	}
}

func TestReportLoadsOnlySelectedAttempts(t *testing.T) {
	for _, mode := range []string{"public", "private"} {
		t.Run(mode, func(t *testing.T) {
			h, s, g, _ := fixture(t)
			var cookie *http.Cookie
			g.actionsToken = "token"
			if mode == "private" {
				s.repo.Mode, s.repo.Visibility, s.rec.Mode, g.repo.Visibility = mode, mode, mode, mode
				cookie = userCookie(t, h)
				g.actionsToken = "user"
			}
			populateReport(s, g, 41)
			g.recent = githubHistory{Runs: []githubRun{g.runs["1041/1"], g.runs["1001/1"]}, Next: "not-needed"}
			const root = "/example/project"
			var first reportSummary
			for i, tc := range []struct {
				path               string
				page, count, calls int
				start, step        int64
			}{
				{root, 1, 20, 19, 1041, -1},
				{root + "/data.json?view=report&page=2", 2, 20, 20, 1021, -1},
				{root + "/data.json?view=report&page=999", 3, 1, 0, 1001, -1},
				{root + "/data.json?view=report&page=2&sort=cost&dir=desc", 2, 20, 20, 1021, 1},
			} {
				s.hydrated, g.historyCalls, g.runCalls = nil, nil, nil
				w := requestWithHeader(h, tc.path, cookie, map[string]string{"X-Stoop-Coverage": "interruptions"})
				if i == 0 && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
					t.Fatalf("expected HTML: %d", w.Code)
				}
				view := readReportResponse(t, w)
				if view.Mode != mode || view.Page != tc.page || view.Pages != 3 || len(view.Rows) != tc.count || view.Unlabeled != 0 {
					t.Fatalf("page %d/%d, rows %d, mode %q, unlabeled %d", view.Page, view.Pages, len(view.Rows), view.Mode, view.Unlabeled)
				}
				if s.lists != 0 || s.attemptReads != i+1 || len(s.hydrated) != tc.count || len(g.runCalls) != tc.calls || !reflect.DeepEqual(g.historyCalls, []string{""}) {
					t.Fatalf("lists %d, index reads %d, hydrated %v, run lookups %v, history %v", s.lists, s.attemptReads, s.hydrated, g.runCalls, g.historyCalls)
				}
				if i == 0 {
					first = view.Summary
					if first.Kept != 41 || first.Labeled != 2 || first.All.Runs != 41 || first.All.Jobs != 82 || first.All.USD != 8610 || first.All.Realized != 287000 {
						t.Fatalf("wrong first-render totals: %+v", first)
					}
				} else if !reflect.DeepEqual(first, view.Summary) {
					t.Fatal("changing page or sort changed the report totals")
				}
				for j, row := range view.Rows {
					want := tc.start + int64(j)*tc.step
					if row.Run.ID != want || s.hydrated[j] != want || row.Cost == nil || row.Cost.USDMicros != 10*(1042-want) ||
						len(row.Commands) != 1 || row.Commands[0].Cmd != fmt.Sprintf("%032x", want) ||
						row.Branch == nil || *row.Branch != fmt.Sprintf("topic/%d", want) || row.Workflow == nil || *row.Workflow != fmt.Sprintf("Build %d", want) {
						t.Fatalf("page %d row %d: wanted run %d with its cost, commands and labels, got %+v", view.Page, j, want, row)
					}
				}
			}
		})
	}
}

func searchReport(h http.Handler, path, encoded string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("X-Stoop-Search", encoded)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestReportSearchJoinsGitHubPagesByRunAndCommit(t *testing.T) {
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	g.actionsToken = "user"
	populateReport(s, g, 6)
	s.records[1].Run.ID, s.records[1].Run.Attempt = 1001, 2
	s.records[5].Run.WorkflowID = 789
	branch, earlierName, newerName := "feature/bug+7-cleanup", "Earlier build", "Newer build"
	older := g.runs["1001/1"]
	older.Branch, older.Name = &branch, &earlierName
	g.runs["1001/1"] = older
	latest := older
	latest.Attempt, latest.Name = 2, &newerName
	mismatch := g.runs["1003/1"]
	mismatch.Branch, mismatch.HeadSHA = older.Branch, strings.Repeat("f", 40)
	unknown := g.runs["1005/1"]
	unknown.Branch = nil
	g.recent = githubHistory{Runs: []githubRun{g.runs["1004/1"], unknown}, Next: "older"}
	g.historyPages = map[string]githubHistory{
		"older":  {Runs: []githubRun{mismatch}, Next: "oldest"},
		"oldest": {Runs: []githubRun{latest}},
	}
	const path = "/example/project/data.json?view=report&source=pull_request&workflow=456&gaps=1&sort=cost&dir=asc"
	view := readReportResponse(t, searchReport(h, path, "FEATURE%2Fbug%2B7", cookie))
	if view.Query.Q != "FEATURE/bug+7" || view.Summary.Kept != 6 || view.Summary.All.Runs != 2 || view.Summary.All.USD != 110 ||
		view.Summary.Labeled != 2 || view.Unlabeled != 2 || len(view.Rows) != 2 {
		t.Fatalf("unexpected search: %+v", view)
	}
	for i, row := range view.Rows {
		if row.Run.ID != 1001 || row.Run.Attempt != int64(2-i) || row.Branch == nil || *row.Branch != *older.Branch ||
			row.Workflow == nil || *row.Workflow != []string{"Newer build", "Earlier build"}[i] {
			t.Fatalf("wrong run or attempt label: %+v", row)
		}
	}
	if !reflect.DeepEqual(g.historyCalls, []string{"", "older", "oldest"}) || !reflect.DeepEqual(g.runCalls, []string{"1001/1"}) || len(s.hydrated) != 2 {
		t.Fatalf("history %v, run lookups %v, hydrated %v", g.historyCalls, g.runCalls, s.hydrated)
	}

	// A direct PR match needs no older branch search, even for missing labels.
	g.historyCalls = nil
	g.runs["1001/2"] = latest
	view = readReportResponse(t, searchReport(h, path, "%237", cookie))
	if view.Summary.All.Runs != 5 || view.Unlabeled != 0 || !reflect.DeepEqual(g.historyCalls, []string{""}) {
		t.Fatalf("PR search returned %d runs, %d unresolved, history %v", view.Summary.All.Runs, view.Unlabeled, g.historyCalls)
	}
}

func TestReportSearchCombinesDirectAndBranchMatches(t *testing.T) {
	h, s, g, _ := fixture(t)
	populateReport(s, g, 3)
	s.records[2].Run.WorkflowID = 789
	match := g.runs["1002/1"]
	branch := "fix/issue-1001"
	match.Branch = &branch
	g.recent.Next = "more"
	g.historyPages = map[string]githubHistory{"more": {Runs: []githubRun{match, g.runs["1001/1"]}, Next: "not-needed"}}
	const path = "/example/project/data.json?view=report&workflow=456"
	view := readReportResponse(t, searchReport(h, path, "1001", nil))
	if len(view.Rows) != 2 || view.Rows[0].Run.ID != 1002 || view.Rows[1].Run.ID != 1001 ||
		view.Summary.Labeled != 2 || view.Unlabeled != 0 || len(g.runCalls) != 0 || !reflect.DeepEqual(g.historyCalls, []string{"", "more"}) {
		t.Fatalf("numeric search lost a match or read past the last candidate: %+v, history %v", view, g.historyCalls)
	}
	g.historyCalls, g.runCalls, s.hydrated = nil, nil, nil
	empty := readReportResponse(t, searchReport(h, "/example/project/data.json?view=report&source=tag&page=5", "topic", nil))
	if empty.Page != 1 || empty.Pages != 1 || len(empty.Rows) != 0 || empty.Summary.All.Runs != 0 || empty.Summary.Kept != 3 ||
		len(s.hydrated) != 0 || len(g.runCalls) != 0 || !reflect.DeepEqual(g.historyCalls, []string{""}) {
		t.Fatal("an empty selection should not load any commands, run labels or older history")
	}
}

func TestReportSharedLinksIgnoreUnrelatedParametersOnlyOnHTML(t *testing.T) {
	h, s, g, _ := fixture(t)
	populateReport(s, g, 21)
	const root = "/example/project"
	view := readReportResponse(t, request(h, "GET", root+"?utm_source=chat&page=2", nil, nil))
	if view.Page != 2 || len(view.Rows) != 1 || view.Rows[0].Run.ID != 1001 {
		t.Fatalf("shared link lost the requested page: %+v", view)
	}
	for _, path := range []string{root + "?utm_source=chat&page=bad", root + "/data.json?view=report&utm_source=chat"} {
		if w := request(h, "GET", path, nil, nil); w.Code != 400 {
			t.Fatalf("invalid query %s: %d", path, w.Code)
		}
	}
	s.listErr = ErrInvalidCursor
	if w := request(h, "GET", root+"?utm_source=chat&before=stale", nil, nil); w.Code != 400 {
		t.Fatalf("stale shared bookmark: %d", w.Code)
	}
}

func TestReportHTMLCursorPreservesPosition(t *testing.T) {
	h, s, g, _ := fixture(t)
	populateReport(s, g, 43)
	// One newer run arrived after a page of 20. The saved cursor now
	// starts at rank 21 (run 1022), not page two's first run (1023).
	s.afterCursor = s.records[21:22]
	const root = "/example/project"
	view := readReportResponse(t, request(h, "GET", root+"?before=valid", nil, nil))
	if view.Offset == nil || *view.Offset != 21 || view.Page != 2 || view.Pages != 3 || view.Summary.All.Runs != 43 ||
		len(view.Rows) != 19 || view.Rows[0].Run.ID != 1022 || view.Rows[18].Run.ID != 1004 || len(s.hydrated) != 19 {
		t.Fatalf("bookmark went to the wrong position: %+v", view)
	}
	next := readReportResponse(t, request(h, "GET", root+"/data.json?view=report&page=3", nil, nil))
	if next.Offset != nil || len(next.Rows) != 3 || next.Rows[0].Run.ID != 1003 {
		t.Fatalf("next page was not contiguous: %+v", next)
	}
	for _, count := range []int{43, 40, 0} {
		s.records = s.records[:count]
		s.afterCursor = []RunRecord{}
		s.hydrated, g.runCalls = nil, nil
		response := request(h, "GET", root+"?before=end", nil, nil)
		if count == 0 {
			if response.Code != 200 || strings.Contains(response.Body.String(), "/auth/login?return=") ||
				strings.Contains(response.Body.String(), "stoop.hosted.history/2") {
				t.Fatalf("empty retained history did not show setup: %d", response.Code)
			}
			continue
		}
		end := readReportResponse(t, response)
		if end.Offset == nil || *end.Offset != count || end.Page != end.Pages || end.Summary.All.Runs != count ||
			len(end.Rows) != 0 || len(s.hydrated) != 0 || len(g.runCalls) != 0 {
			t.Fatalf("exhausted bookmark repeated rows with %d retained: %+v", count, end)
		}
	}
}

func TestReportBreakdownOnlyOnCurrentClients(t *testing.T) {
	h, s, _, _ := fixture(t)
	s.rec.V = 2
	s.rec.Cost = &Cost{Rates: "stoop-rates/2", PricedMS: 7000, ProjectedUnpricedMS: 9000}
	s.rec.Comparison = &Comparison{WithoutMS: 9000, WithMS: 2000, Matched: 1}
	s.rec.Breakdown = &Breakdown{
		Jobs:    JobOutcomes{Mixed: 1, NotLaunched: 1, Other: 1},
		Classes: []RateClass{{Class: "github-linux-x64", RealizedMS: 7000}},
	}
	const root = "/example/project"
	single := fmt.Sprintf("%s/runs/%d/attempts/%d", root, s.rec.Run.ID, s.rec.Run.Attempt)
	for _, path := range []string{root + "/data.json", root + "/data.json?before=valid", single + "/data.json"} {
		w := request(h, "GET", path, nil, nil)
		var legacy struct {
			Schema string
			Rows   []map[string]json.RawMessage
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &legacy) != nil || legacy.Schema != "stoop.hosted.history/1" ||
			len(legacy.Rows) != 1 || legacy.Rows[0]["breakdown"] != nil || legacy.Rows[0]["cost"] == nil {
			t.Fatalf("legacy shape changed on %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{root, root + "/data.json?view=report", single} {
		w := request(h, "GET", path, nil, nil)
		body := w.Body.String()
		if path == root || path == single {
			_, _, body = dashboardInline(t, body)
		}
		var data historyData
		if w.Code != 200 || json.Unmarshal([]byte(body), &data) != nil || len(data.Rows) != 1 ||
			data.Rows[0].Breakdown == nil || data.Rows[0].Breakdown.Jobs.Mixed != 1 || len(data.Rows[0].Breakdown.Classes) != 1 {
			t.Fatalf("current report lost evidence on %s: %d %s", path, w.Code, body)
		}
	}
}

func TestReportKeepsLegacyJSONAndSingleAttempt(t *testing.T) {
	h, s, g, _ := fixture(t)
	populateReport(s, g, 21)
	s.next = "next-page"
	for _, path := range []string{"/example/project/data.json", "/example/project/data.json?before=valid"} {
		w := request(h, "GET", path, nil, nil)
		var legacy historyData
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &legacy) != nil || legacy.Schema != "stoop.hosted.history/1" ||
			len(legacy.Rows) != 20 || legacy.Next == nil || *legacy.Next != s.next || s.attemptReads != 0 {
			t.Fatalf("unexpected legacy page: status %d, schema %q, rows %d", w.Code, legacy.Schema, len(legacy.Rows))
		}
	}
	path := fmt.Sprintf("/example/project/runs/%d/attempts/%d", s.rec.Run.ID, s.rec.Run.Attempt)
	for _, suffix := range []string{"", "/data.json", "/data.json?view=report"} {
		w := request(h, "GET", path+suffix, nil, nil)
		body := w.Body.String()
		if suffix == "" {
			_, _, body = dashboardInline(t, body)
		}
		var detail historyData
		if w.Code != 200 || json.Unmarshal([]byte(body), &detail) != nil || detail.Schema != "stoop.hosted.history/1" ||
			len(detail.Rows) != 1 || detail.Rows[0].Run.ID != s.rec.Run.ID || detail.Next != nil || s.attemptReads != 0 {
			t.Fatalf("unexpected detail: status %d, schema %q, rows %d", w.Code, detail.Schema, len(detail.Rows))
		}
	}
}

func TestReportSearchRejectsFailedOrCyclicPagination(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{errDenied, 404}, {errUnauthorized, 401}, {errGitHubTransient, 503}, {errGitHubQuota, 503}, {nil, 503},
	} {
		h, s, g, _ := pairedFixture(t)
		populateReport(s, g, 2)
		g.actionsToken = "user"
		g.recent = githubHistory{Runs: []githubRun{g.runs["1002/1"]}, Next: "older"}
		g.historyPages = map[string]githubHistory{"older": {Next: "older"}}
		g.historyErrors = map[string]error{"older": tc.err}
		w := searchReport(h, "/example/project/data.json?view=report", "topic", userCookie(t, h))
		if w.Code != tc.status || len(s.hydrated) != 0 || strings.Contains(w.Body.String(), "topic") || len(g.historyCalls) != 2 {
			t.Fatalf("%v: got %d %q, calls %v, hydrated %v", tc.err, w.Code, w.Body.String(), g.historyCalls, s.hydrated)
		}
		if tc.status == 401 && len(w.Result().Cookies()) == 0 {
			t.Fatal("expired search session not cleared")
		}
	}
}

func TestReportSearchBudgetsOnlyAnonymousContinuations(t *testing.T) {
	for _, mode := range []string{"public", "private"} {
		h, s, g, _ := fixture(t)
		s.repo.Mode, s.repo.Visibility, s.rec.Mode, g.repo.Visibility = mode, mode, mode, mode
		var cookie *http.Cookie
		if mode == "private" {
			g.actionsToken = "user"
			cookie = userCookie(t, h)
		}
		populateReport(s, g, 2)
		g.recent.Next = "second"
		g.historyPages = map[string]githubHistory{
			"second": {Runs: []githubRun{g.runs["1002/1"]}, Next: "third"},
			"third":  {Runs: []githubRun{g.runs["1001/1"]}},
		}
		h.limits = map[string]window{s.repo.ID: {start: time.Now(), count: 198}}
		w := searchReport(h, "/example/project/data.json?view=report", "topic", cookie)
		if mode == "public" {
			if w.Code != 429 || w.Body.String() != "Too Many Requests\n" || len(s.hydrated) != 0 ||
				!reflect.DeepEqual(g.historyCalls, []string{"", "second"}) {
				t.Fatalf("public search passed the budget: %d, history %v, hydrated %v", w.Code, g.historyCalls, s.hydrated)
			}
		} else {
			view := readReportResponse(t, w)
			if view.Summary.All.Runs != 2 || len(view.Rows) != 2 || h.limits[s.repo.ID].count != 198 ||
				!reflect.DeepEqual(g.historyCalls, []string{"", "second", "third"}) {
				t.Fatal("private search was charged against the anonymous budget")
			}
		}
	}
}

func TestReportChecksActionsBeforeInvalidQuery(t *testing.T) {
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	g.actionsToken = "user"
	for _, path := range []string{
		"/example/project?page=bad",
		"/example/project/data.json?view=report&page=0",
		"/example/project/data.json?before=" + strings.Repeat("a", 1025),
	} {
		g.errorActions = errDenied
		denied := request(h, "GET", path, nil, cookie)
		s.missing = true
		missing := request(h, "GET", path, nil, cookie)
		s.missing = false
		want := http.StatusNotFound
		if !strings.Contains(path, "/data.json") {
			want = http.StatusOK
		}
		if denied.Code != want || denied.Code != missing.Code || denied.Body.String() != missing.Body.String() {
			t.Fatalf("query disclosed enrollment: denied %d, missing %d", denied.Code, missing.Code)
		}
		g.errorActions = nil
		if w := request(h, "GET", path, nil, cookie); w.Code != 400 {
			t.Fatalf("authorized reader did not get a query error: %d", w.Code)
		}
	}
	if s.attemptReads != 0 || s.lists != 0 {
		t.Fatal("unauthorized or malformed request reached the run store")
	}
}

func TestReportMissingAttemptAfterActionsAccess(t *testing.T) {
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	g.actionsToken = "user"
	g.runErrors = map[string]error{reportLabelKey(&s.rec.Run): errGitHubNotFound}
	const path = "/example/project/data.json?view=report"
	term := strconv.FormatInt(s.rec.Run.ID, 10)
	view := readReportResponse(t, searchReport(h, path, term, cookie))
	if view.Summary.All.Runs != 1 || len(view.Rows) != 1 || view.Rows[0].Run.ID != s.rec.Run.ID ||
		view.Rows[0].Branch != nil || view.Rows[0].Workflow != nil || view.Unlabeled != 0 {
		t.Fatalf("missing GitHub labels lost a direct match: %+v", view)
	}
	single := fmt.Sprintf("/example/project/runs/%d/attempts/%d/data.json", s.rec.Run.ID, s.rec.Run.Attempt)
	if w := request(h, "GET", single, nil, cookie); w.Code != 404 {
		t.Fatalf("single attempt bypassed live run check: %d", w.Code)
	}
	g.runErrors[reportLabelKey(&s.rec.Run)] = errDenied
	if w := searchReport(h, path, term, cookie); w.Code != 404 {
		t.Fatalf("attempt permission error treated as missing label: %d", w.Code)
	}
	g.runErrors, g.runCalls = nil, nil
	g.errorActions = errGitHubNotFound
	if w := searchReport(h, path, term, cookie); w.Code != 404 || len(g.runCalls) != 0 {
		t.Fatalf("repository Actions failure treated as missing label: %d, calls %v", w.Code, g.runCalls)
	}
}

func TestReportAccessAndSnapshotFailures(t *testing.T) {
	const path = "/example/project/data.json?view=report&page=2"
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	populateReport(s, g, 21)
	if w := request(h, "GET", path, nil, nil); w.Code != 401 || g.calls != 0 || s.attemptReads != 0 {
		t.Fatalf("private page without session: %d", w.Code)
	}
	g.errorActions = errDenied
	if w := request(h, "GET", path, nil, cookie); w.Code != 404 || s.attemptReads != 0 {
		t.Fatalf("revoked access reached history: %d", w.Code)
	}
	g.errorActions = nil
	s.records[20].Mode = "public"
	if w := request(h, "GET", path, nil, cookie); w.Code != 404 || len(s.hydrated) != 0 {
		t.Fatalf("off-page mode mismatch exposed aggregate: %d", w.Code)
	}
	s.records[20].Mode = "private"
	s.recordsErr = ErrHistoryChanged
	if w := request(h, "GET", path, nil, cookie); w.Code != 409 || w.Body.String() != "Conflict\n" {
		t.Fatalf("stale index: %d %q", w.Code, w.Body.String())
	}
	s.recordsErr = nil
	g.runErrors = map[string]error{"1001/1": errDenied}
	if w := request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatalf("page with denied attempt: %d", w.Code)
	}
	for _, extra := range []string{"&page=1", "&q=private-name", "&before=stale", "&sort=bad"} {
		if w := request(h, "GET", path+extra, nil, cookie); w.Code != 400 || w.Body.String() != "Bad Request\n" {
			t.Fatalf("invalid report request: %d %q", w.Code, w.Body.String())
		}
	}
	h, s, g, _ = fixture(t)
	g.errorActions = errGitHubTransient
	view := readReportResponse(t, request(h, "GET", path, nil, nil))
	if view.Summary.All.Runs != 1 || view.Summary.Labeled != 0 || len(view.Rows) != 1 || view.Rows[0].Branch != nil {
		t.Fatal("public report lost totals or supplied labels during GitHub outage")
	}
	if w := searchReport(h, path, "missing-label", nil); w.Code != 503 {
		t.Fatalf("public branch search silently lost labels: %d", w.Code)
	}
	h.limits = map[string]window{s.repo.ID: {start: time.Now(), count: 200}}
	if w := request(h, "GET", path, nil, nil); w.Code != 429 {
		t.Fatalf("report ignored anonymous read budget: %d", w.Code)
	}
}

func TestHistoryTransientAndCursorErrors(t *testing.T) {
	h, s, g, _ := fixture(t)
	path := "/example/project/data.json"
	g.errorActions = errGitHubTransient
	if w := request(h, "GET", path, nil, nil); w.Code != 200 {
		t.Fatalf("public transient: %d", w.Code)
	}
	g.errorActions = errDenied
	if w := request(h, "GET", path, nil, nil); w.Code != 404 {
		t.Fatalf("public denied: %d", w.Code)
	}
	g.errorActions = errGitHubQuota
	if w := request(h, "GET", path, nil, nil); w.Code != 503 || w.Body.String() != "Service Unavailable\n" {
		t.Fatalf("quota refusal served public fallback: %d", w.Code)
	}
	g.errorActions = nil
	key := fmt.Sprintf("%d/%d", s.rec.Run.ID, s.rec.Run.Attempt)
	g.runErrors = map[string]error{key: errGitHubTransient}
	if w := request(h, "GET", path, nil, nil); w.Code != 200 {
		t.Fatalf("public attempt enrichment outage: %d", w.Code)
	}
	g.runErrors[key] = errDenied
	if w := request(h, "GET", path, nil, nil); w.Code != 404 {
		t.Fatalf("public attempt permission denial: %d", w.Code)
	}
	g.runErrors = nil
	s.listErr = ErrInvalidCursor
	for _, p := range []string{"/example/project?before=stale", path + "?before=stale"} {
		if w := request(h, "GET", p, nil, nil); w.Code != 400 {
			t.Fatalf("cursor %s: %d", p, w.Code)
		}
	}
	s.listErr = nil
	s.repo.ID, s.repo.Mode, s.repo.Visibility = "2", "private", "private"
	s.rec.Mode = "private"
	g.repo.ID, g.repo.Visibility = 2, "private"
	cookie := userCookie(t, h)
	g.runErrors = map[string]error{key: errGitHubTransient}
	if w := request(h, "GET", path, nil, cookie); w.Code != 503 {
		t.Fatalf("private attempt enrichment outage: %d", w.Code)
	}
	g.runErrors = nil
	g.errorActions = errGitHubTransient
	if w := request(h, "GET", path, nil, cookie); w.Code != 503 {
		t.Fatalf("private transient: %d", w.Code)
	}
	g.errorActions = errDenied
	if w := request(h, "GET", path, nil, cookie); w.Code != 404 {
		t.Fatalf("private denied: %d", w.Code)
	}
}

func TestMissingHistoryStopsSignedInLoop(t *testing.T) {
	h, s, g, _ := fixture(t)
	cookie := userCookie(t, h)
	run := fmt.Sprintf("/example/project/runs/%d/attempts/%d", s.rec.Run.ID, s.rec.Run.Attempt)
	for _, missing := range []bool{true, false} {
		s.missing = missing
		if !missing {
			delete(h.Owners, s.repo.OwnerID)
		}
		for _, p := range []string{"/example/project", "/example/project/data.json", run, run + "/data.json"} {
			signed := request(h, "GET", p, nil, cookie)
			if p == "/example/project" {
				if signed.Code != 200 || !strings.Contains(signed.Body.String(), "/auth/login?return=") {
					t.Fatalf("signed-in missing %s: %d", p, signed.Code)
				}
			} else if signed.Code != 404 {
				t.Fatalf("signed-in missing %s: %d", p, signed.Code)
			}
			w := request(h, "GET", p, nil, nil)
			switch {
			case p == "/example/project":
				if w.Code != 200 || w.Body.String() != signed.Body.String() {
					t.Fatalf("anonymous missing HTML: %d", w.Code)
				}
			case strings.HasSuffix(p, ".json"):
				if w.Code != 401 {
					t.Fatalf("anonymous missing JSON: %d", w.Code)
				}
			default:
				if w.Code != 302 || !strings.HasPrefix(w.Header().Get("Location"), "/auth/login?return=") {
					t.Fatalf("anonymous missing attempt: %d", w.Code)
				}
			}
		}
	}
	if g.calls != 0 || len(g.runCalls) != 0 || s.withdrawn {
		t.Fatal("missing or removed history reached GitHub or changed the store")
	}
}

func TestRepositorySetupDoesNotDiscloseAccess(t *testing.T) {
	const path = "/example/project"
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	s.missing = true
	missing := request(h, "GET", path, nil, nil)
	if missing.Code != 200 || missing.Header().Get("Location") != "" ||
		!strings.Contains(missing.Body.String(), "/auth/login?return=") {
		t.Fatalf("missing repository did not offer sign-in: %d", missing.Code)
	}
	s.missing = false
	private := request(h, "GET", path, nil, nil)
	if private.Code != missing.Code || private.Body.String() != missing.Body.String() ||
		g.calls != 0 || len(g.historyCalls) != 0 || s.attemptReads != 0 {
		t.Fatal("signed-out private report differs or reached private history")
	}

	g.errorActions = errDenied
	denied := request(h, "GET", path, nil, cookie)
	if denied.Code != missing.Code || denied.Body.String() != missing.Body.String() || s.attemptReads != 0 {
		t.Fatal("denied Actions access differs or reached private history")
	}
	g.errorActions = nil
	g.err = errGitHubNotFound
	uninstalled := request(h, "GET", path, nil, cookie)
	if uninstalled.Code != missing.Code || uninstalled.Body.String() != missing.Body.String() || !s.withdrawn {
		t.Fatal("withdrawn installation differs or was not withdrawn")
	}
	g.err = errGitHubTransient
	if w := request(h, "GET", path, nil, cookie); w.Code != 503 {
		t.Fatalf("installation error hidden by setup: %d", w.Code)
	}
}

func TestRepositorySetupNeverReadsBadgeBeforeAuthorization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, s, g, _ := pairedFixture(t)
		badgeCalls := 0
		h.metrics = &metricsReader{client: &http.Client{Transport: metricsTransport(func(*http.Request) (*http.Response, error) {
			badgeCalls++
			return nil, errors.New("unexpected badge read")
		})}}
		const path = "/example/project"
		if w := request(h, "GET", path, nil, nil); w.Code != 200 {
			t.Fatalf("signed-out private setup: %d", w.Code)
		}
		cookie := userCookie(t, h)
		g.errorActions = errDenied
		if w := request(h, "GET", path, nil, cookie); w.Code != 200 {
			t.Fatalf("denied private setup: %d", w.Code)
		}
		g.errorActions = nil
		g.runErrors = map[string]error{reportLabelKey(&s.rec.Run): errDenied}
		if w := request(h, "GET", path, nil, cookie); w.Code != 200 {
			t.Fatalf("denied attempt setup: %d", w.Code)
		}
		synctest.Wait()
		if badgeCalls != 0 {
			t.Fatalf("unauthorized badge requests: %d", badgeCalls)
		}
	})
}

func TestRepositorySetupEmptyAndFilteredHistory(t *testing.T) {
	const path = "/example/project"
	h, s, _, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	s.records = []RunRecord{}
	w := request(h, "GET", path, nil, cookie)
	if w.Code != 200 || strings.Contains(w.Body.String(), "/auth/login?return=") {
		t.Fatalf("authorized empty history did not show setup without sign-in: %d", w.Code)
	}
	if s.attemptReads != 1 {
		t.Fatal("empty setup did not check retained history")
	}
	s.records = []RunRecord{s.rec}
	w = request(h, "GET", path+"?source=not-a-source", nil, cookie)
	if w.Code != 400 {
		t.Fatalf("invalid filter: %d", w.Code)
	}
	w = request(h, "GET", path+"?workflow=9007199254740991", nil, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "stoop.hosted.history/2") {
		t.Fatalf("filter on existing history did not retain dashboard: %d", w.Code)
	}
}

func TestDisabledRoutesAvoidGitHub(t *testing.T) {
	h, _, g, _ := fixture(t)
	h.PublishAccepted = false
	h.ViewsAccepted = false
	for _, path := range []string{"/v1/runs", "/", "/example/project", "/github/example/project", "/auth/login"} {
		if w := request(h, "GET", path, nil, nil); w.Code != 410 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	if g.calls != 0 {
		t.Fatal("disabled route reached github")
	}
}

func validOverageRun(t *testing.T, id, workflowID int64, refKind string, pr *int64, startedAt int64, mode string, classes ...RateClass) RunRecord {
	t.Helper()
	var ms, usd int64
	for _, c := range classes {
		ms += c.RealizedMS
		usd += c.USDMicros
	}
	rec := RunRecord{
		V: 2, Mode: mode,
		Run: Run{
			ID: id, Attempt: 1, WorkflowID: workflowID, HeadSHA: strings.Repeat("ab", 20),
			Event: "pull_request", RefKind: refKind, PRNumber: pr,
			StartedAt: startedAt, UpdatedAt: startedAt + 60, Conclusion: "success",
		},
		Totals:     Totals{Jobs: 1, Tracked: 1, Commands: 1, Skipped: 1},
		Savings:    Savings{RealizedMS: ms, PostLaunchMS: ms},
		Comparison: &Comparison{WithoutMS: ms, Matched: 1},
		Cost:       &Cost{Rates: "stoop-rates/2", PricedMS: ms, USDMicros: usd},
		Breakdown:  &Breakdown{Jobs: JobOutcomes{Stooped: 1}, Classes: classes},
		Commands:   []Command{{Cmd: fmt.Sprintf("%032x", id), Decision: "skip"}},
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRun(raw)
	if err != nil {
		t.Fatalf("invalid test record %d: %v", id, err)
	}
	return decoded
}

func requestWithHeader(h http.Handler, path string, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestReportOverageHTTPAndLegacyCompatibility(t *testing.T) {
	h, s, g, _ := pairedFixture(t)
	cookie := userCookie(t, h)
	g.actionsToken = "user"
	dayStart := (time.Now().UTC().Unix() / 86400) * 86400
	pr1, pr2 := int64(42), int64(43)

	// Mix: legacy lump (65k), private GH x64 (60k), NS 4x8 (48k -> 72k overage), two separate
	// 50ms 2x4 runs (1+1 prepaid -> 2+2 overage), an unpriced run, and 18 GH runs across 2 pages.
	lump := RunRecord{
		V: 2, Mode: "private",
		Run: Run{
			ID: 1, Attempt: 1, WorkflowID: 101, HeadSHA: strings.Repeat("ab", 20),
			Event: "pull_request", RefKind: "pull_request", PRNumber: &pr1,
			StartedAt: dayStart + 1, UpdatedAt: dayStart + 61, Conclusion: "success",
		},
		Totals:     Totals{Jobs: 1, Tracked: 1, Commands: 1, Skipped: 1},
		Savings:    Savings{RealizedMS: 650000, PostLaunchMS: 650000},
		Comparison: &Comparison{WithoutMS: 650000, Matched: 1},
		Cost:       &Cost{Rates: "stoop-rates/1", PricedMS: 650000, USDMicros: 65000},
		Commands:   []Command{{Cmd: fmt.Sprintf("%032x", 1), Decision: "skip"}},
	}
	if _, err := DecodeRun(marshalBreakdownRun(t, lump)); err != nil {
		t.Fatal(err)
	}
	gh := validOverageRun(t, 2, 101, "pull_request", &pr1, dayStart+2, "private",
		RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 600000, USDMicros: 60000},
	)
	ns4x8 := validOverageRun(t, 3, 101, "pull_request", &pr1, dayStart+3, "private",
		RateClass{Class: "namespace-linux-amd64-4x8", USDMicrosPerMinute: 4000, RealizedMS: 720000, USDMicros: 48000},
	)
	ns2x4A := validOverageRun(t, 4, 102, "branch", nil, dayStart+4, "private",
		RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 50, USDMicros: 1},
	)
	ns2x4B := validOverageRun(t, 5, 102, "branch", nil, dayStart+5, "private",
		RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 50, USDMicros: 1},
	)
	unpriced := RunRecord{
		V: 2, Mode: "private",
		Run: Run{
			ID: 6, Attempt: 1, WorkflowID: 103, HeadSHA: strings.Repeat("ab", 20),
			Event: "merge_group", RefKind: "merge_queue", PRNumber: &pr2,
			StartedAt: dayStart + 6, UpdatedAt: dayStart + 66, Conclusion: "success",
		},
		Totals:     Totals{Jobs: 1, Tracked: 1, Commands: 1, Skipped: 1},
		Savings:    Savings{RealizedMS: 60000, PostLaunchMS: 60000},
		Comparison: &Comparison{WithoutMS: 60000, Matched: 1},
		Cost:       &Cost{Rates: "stoop-rates/2", UnpricedMS: 60000},
		Breakdown:  &Breakdown{Jobs: JobOutcomes{Stooped: 1}, Classes: []RateClass{}},
		Commands:   []Command{{Cmd: fmt.Sprintf("%032x", 6), Decision: "skip"}},
	}
	records := []RunRecord{lump, gh, ns4x8, ns2x4A, ns2x4B, unpriced}
	for i := int64(1); i <= 18; i++ {
		records = append(records, validOverageRun(t, 100+i, 101, "pull_request", &pr1, dayStart+10+i, "private",
			RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: (610 + i) * 1000, USDMicros: (610 + i) * 100},
		))
	}
	s.records = records
	s.rec = ns4x8
	snapshot := slicesCloneRecords(records)
	g.runs = make(map[string]githubRun, len(records))
	for _, r := range records {
		branch, wf := "feat/ns", "CI"
		if r.Run.WorkflowID == 101 {
			branch = "feat/pr"
		}
		run := githubRun{
			ID: r.Run.ID, Attempt: r.Run.Attempt, HeadSHA: r.Run.HeadSHA,
			Branch: &branch, Name: &wf, WorkflowID: r.Run.WorkflowID,
		}
		g.runs[reportLabelKey(&r.Run)] = run
		if r.Run.ID == 4 || r.Run.ID == 5 {
			g.recent.Runs = append(g.recent.Runs, run)
		}
	}

	// 1. Headerless legacy data.json and single-attempt endpoints stay untouched even with X-Stoop-Rates.
	for _, path := range []string{
		"/example/project/data.json",
		"/example/project/runs/3/attempts/1/data.json",
		"/example/project/runs/3/attempts/1/data.json?view=report",
		"/example/project/runs/3/attempts/1",
	} {
		w := requestWithHeader(h, path, cookie, map[string]string{"X-Stoop-Rates": "overage"})
		if w.Code != 200 {
			t.Fatalf("%s: status %d", path, w.Code)
		}
		body := w.Body.String()
		if !strings.HasSuffix(path, ".json") && !strings.Contains(path, ".json?") {
			_, _, body = dashboardInline(t, body)
		}
		var legacy historyData
		if err := json.Unmarshal([]byte(body), &legacy); err != nil || legacy.Schema != "stoop.hosted.history/1" || strings.Contains(body, "overage") {
			t.Fatalf("%s altered legacy/attempt wire shape: %s, err=%v", path, body, err)
		}
	}

	// 2. view=report JSON without X-Stoop-Rates keeps exact existing wire shape and prepaid cost sort.
	wNoHdr := requestWithHeader(h, "/example/project/data.json?view=report&sort=cost&dir=desc&page=1", cookie, nil)
	if wNoHdr.Code != 200 || strings.Contains(wNoHdr.Body.String(), "overage") {
		t.Fatalf("headerless view=report exposed overage: %d %s", wNoHdr.Code, wNoHdr.Body.String())
	}
	vNoHdr := readReportResponse(t, wNoHdr)
	if vNoHdr.Rows[0].Run.ID != 1 || vNoHdr.Rows[19].Run.ID != 2 {
		t.Fatalf("headerless cost desc should put lump(65k) first and gh(60k) 20th, got first=%d last=%d", vNoHdr.Rows[0].Run.ID, vNoHdr.Rows[19].Run.ID)
	}
	wNoHdrP2 := readReportResponse(t, requestWithHeader(h, "/example/project/data.json?view=report&sort=cost&dir=desc&page=2", cookie, nil))
	if len(wNoHdrP2.Rows) != 4 || wNoHdrP2.Rows[0].Run.ID != 3 || wNoHdrP2.Rows[1].Run.ID != 5 || wNoHdrP2.Rows[2].Run.ID != 4 || wNoHdrP2.Rows[3].Run.ID != 6 {
		t.Fatalf("headerless page 2 cost order wrong: %+v", wNoHdrP2.Rows)
	}

	// 3. view=report JSON WITH X-Stoop-Rates: overage enables overage totals, groups, and cost order across pages.
	hdr := map[string]string{"X-Stoop-Rates": "overage", "X-Stoop-Coverage": "interruptions"}
	wOverP1 := requestWithHeader(h, "/example/project/data.json?view=report&sort=cost&dir=desc&page=1", cookie, hdr)
	if wOverP1.Code != 200 {
		t.Fatalf("overage page 1: %d", wOverP1.Code)
	}
	rawOverP1 := wOverP1.Body.String()
	var rawMap map[string]any
	if err := json.Unmarshal([]byte(rawOverP1), &rawMap); err != nil {
		t.Fatal(err)
	}
	if _, leaked := rawMap["query"].(map[string]any)["overage"]; leaked {
		t.Fatalf("query leaked overage key: %v", rawMap["query"])
	}
	vOverP1 := readReportResponse(t, wOverP1)
	vOverP2 := readReportResponse(t, requestWithHeader(h, "/example/project/data.json?view=report&sort=cost&dir=desc&page=2", cookie, hdr))
	if !reflect.DeepEqual(vOverP1.Summary, vOverP2.Summary) {
		t.Fatal("summary differed between page 1 and page 2")
	}
	if vOverP1.Rows[0].Run.ID != 3 || vOverP1.Rows[1].Run.ID != 1 ||
		len(vOverP2.Rows) != 4 || vOverP2.Rows[0].Run.ID != 2 || vOverP2.Rows[1].Run.ID != 5 || vOverP2.Rows[2].Run.ID != 4 || vOverP2.Rows[3].Run.ID != 6 {
		t.Fatalf("overage desc order across pages wrong: p1[0]=%d p1[1]=%d p2=%d,%d,%d,%d",
			vOverP1.Rows[0].Run.ID, vOverP1.Rows[1].Run.ID, vOverP2.Rows[0].Run.ID, vOverP2.Rows[1].Run.ID, vOverP2.Rows[2].Run.ID, vOverP2.Rows[3].Run.ID)
	}
	// Check reverse sort direction (asc) with overage across pages.
	vAscP1 := readReportResponse(t, requestWithHeader(h, "/example/project/data.json?view=report&sort=cost&dir=asc&page=1", cookie, hdr))
	vAscP2 := readReportResponse(t, requestWithHeader(h, "/example/project/data.json?view=report&sort=cost&dir=asc&page=2", cookie, hdr))
	if vAscP1.Rows[0].Run.ID != 6 || vAscP1.Rows[1].Run.ID != 5 || vAscP1.Rows[2].Run.ID != 4 || vAscP1.Rows[3].Run.ID != 2 ||
		vAscP2.Rows[2].Run.ID != 1 || vAscP2.Rows[3].Run.ID != 3 {
		t.Fatalf("overage asc order across pages wrong: p1=%d,%d,%d,%d p2=%d,%d",
			vAscP1.Rows[0].Run.ID, vAscP1.Rows[1].Run.ID, vAscP1.Rows[2].Run.ID, vAscP1.Rows[3].Run.ID, vAscP2.Rows[2].Run.ID, vAscP2.Rows[3].Run.ID)
	}
	groupByKey := func(list []*reportGroup) map[string]*reportGroup {
		out := make(map[string]*reportGroup, len(list))
		for _, g := range list {
			out[g.Key] = g
		}
		return out
	}
	src := groupByKey(vOverP1.Summary.BySource)
	wf := groupByKey(vOverP1.Summary.ByWorkflow)
	prs := groupByKey(vOverP1.Summary.ByPR)
	br := groupByKey(vOverP1.Summary.ByBranch)
	if *src["pull_request"].OverageAdded != 24000 || *src["branch"].OverageAdded != 2 || src["merge_queue"].OverageAdded != nil ||
		*wf["101"].OverageAdded != 24000 || *wf["102"].OverageAdded != 2 || wf["103"].OverageAdded != nil ||
		*prs["42"].OverageAdded != 24000 || prs["43"].OverageAdded != nil ||
		*br["feat/ns"].OverageAdded != 2 {
		t.Fatalf("group overage_added wrong: src=%+v wf=%+v pr=%+v br=%+v", src, wf, prs, br)
	}
	summaryMap := rawMap["summary"].(map[string]any)
	for _, entry := range summaryMap["by_source"].([]any) {
		g := entry.(map[string]any)
		_, has := g["overage_added"]
		if (g["key"] == "merge_queue") == has {
			t.Fatalf("unexpected raw overage_added presence on by_source: %v", g)
		}
	}
	allOverage := summaryMap["all"].(map[string]any)["overage"].(map[string]any)
	if allOverage["added"] != float64(24002) || len(allOverage["classes"].([]any)) != 2 {
		t.Fatalf("raw summary.all.overage wrong: %v", allOverage)
	}
	// Combined search + overage header stays scoped to searched branch.
	vSearch := readReportResponse(t, requestWithHeader(h, "/example/project/data.json?view=report", cookie, map[string]string{
		"X-Stoop-Search": "feat%2Fns",
		"X-Stoop-Rates":  "overage",
	}))
	if vSearch.Summary.All.Runs != 2 || vSearch.Summary.All.USD != 2 || vSearch.Summary.All.Overage == nil || vSearch.Summary.All.Overage.Added != 2 {
		t.Fatalf("search + overage wrong: %+v", vSearch.Summary.All)
	}
	// Check filtered request (sub-minute branch runs: prepaid 2 -> overage 4; unpriced queue run omits overage).
	vSub := readReportResponse(t, requestWithHeader(h, "/example/project/data.json?view=report&source=branch", cookie, hdr))
	if vSub.Summary.All.USD != 2 || vSub.Summary.All.Overage == nil || vSub.Summary.All.Overage.Added != 2 ||
		len(vSub.Summary.All.Overage.Classes) != 1 || vSub.Summary.All.Overage.Classes[0].USDMicros != 4 ||
		len(vSub.Summary.ByBranch) != 1 || vSub.Summary.ByBranch[0].OverageAdded == nil || *vSub.Summary.ByBranch[0].OverageAdded != 2 {
		t.Fatalf("filtered branch sub-minute totals: %+v", vSub.Summary)
	}
	wUnpricedOnly := requestWithHeader(h, "/example/project/data.json?view=report&workflow=103", cookie, hdr)
	if wUnpricedOnly.Code != 200 || strings.Contains(wUnpricedOnly.Body.String(), "overage") {
		t.Fatalf("filtered workflow with no Namespace rows should omit overage: %s", wUnpricedOnly.Body.String())
	}

	// 4. Automatic HTML first paint (no X-Stoop-Rates header) includes overage and sorts cost by overage.
	wHTML := requestWithHeader(h, "/example/project?sort=cost&dir=desc", cookie, nil)
	vHTML := readReportResponse(t, wHTML)
	if vHTML.Rows[0].Run.ID != 3 || !reflect.DeepEqual(vHTML.Summary, vOverP1.Summary) {
		t.Fatalf("automatic HTML first paint disagreed with header opt-in: first=%d", vHTML.Rows[0].Run.ID)
	}

	// 5. Invalid X-Stoop-Rates returns 400 when authorized, and 404 when Actions access is denied.
	for _, bad := range []string{"prepaid", "unknown"} {
		if w := requestWithHeader(h, "/example/project/data.json?view=report", cookie, map[string]string{"X-Stoop-Rates": bad}); w.Code != 400 {
			t.Fatalf("invalid X-Stoop-Rates %q returned %d", bad, w.Code)
		}
	}
	rDup := httptest.NewRequest("GET", "/example/project/data.json?view=report", nil)
	rDup.AddCookie(cookie)
	rDup.Header.Add("X-Stoop-Rates", "overage")
	rDup.Header.Add("X-Stoop-Rates", "overage")
	wDup := httptest.NewRecorder()
	h.ServeHTTP(wDup, rDup)
	if wDup.Code != 400 {
		t.Fatalf("duplicate X-Stoop-Rates returned %d", wDup.Code)
	}
	g.errorActions = errDenied
	if w := requestWithHeader(h, "/example/project/data.json?view=report", cookie, map[string]string{"X-Stoop-Rates": "bad"}); w.Code != 404 {
		t.Fatalf("invalid X-Stoop-Rates before Actions check disclosed enrollment: %d", w.Code)
	}
	g.errorActions = nil

	// 6. Public repo: GitHub-only omits overage even on HTML; mixed public repo reprices only Namespace.
	hPub, sPub, gPub, _ := fixture(t)
	pubGH := validOverageRun(t, 201, 11, "branch", nil, dayStart+1, "public",
		RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 0, RealizedMS: 600000, USDMicros: 0},
	)
	sPub.records = []RunRecord{pubGH}
	gPub.runs = map[string]githubRun{reportLabelKey(&pubGH.Run): {ID: 201, Attempt: 1, HeadSHA: pubGH.Run.HeadSHA}}
	wPubHTML := requestWithHeader(hPub, "/example/project", nil, nil)
	if _, _, island := dashboardInline(t, wPubHTML.Body.String()); strings.Contains(island, "overage") {
		t.Fatalf("public GitHub-only HTML leaked overage: %s", island)
	}
	pubNS := validOverageRun(t, 202, 11, "branch", nil, dayStart+2, "public",
		RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 0, RealizedMS: 600000, USDMicros: 0},
		RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 60000, USDMicros: 2000},
	)
	sPub.records = []RunRecord{pubGH, pubNS}
	gPub.runs[reportLabelKey(&pubNS.Run)] = githubRun{ID: 202, Attempt: 1, HeadSHA: pubNS.Run.HeadSHA}
	vPubMixed := readReportResponse(t, requestWithHeader(hPub, "/example/project", nil, nil))
	if vPubMixed.Summary.All.USD != 2000 || vPubMixed.Summary.All.Overage == nil || vPubMixed.Summary.All.Overage.Added != 1000 ||
		len(vPubMixed.Summary.All.Overage.Classes) != 1 || vPubMixed.Summary.All.Overage.Classes[0].Class != "namespace-linux-amd64-2x4" {
		t.Fatalf("public mixed repo overage wrong: %+v", vPubMixed.Summary.All)
	}

	// 7. Published records stay immutable and no writes happened.
	if !reflect.DeepEqual(s.records, snapshot) || s.published || s.withdrawn {
		t.Fatal("published records were mutated or store saw writes")
	}
}

func slicesCloneRecords(in []RunRecord) []RunRecord {
	out := make([]RunRecord, len(in))
	for i, r := range in {
		if r.Run.PRNumber != nil {
			pr := *r.Run.PRNumber
			r.Run.PRNumber = &pr
		}
		if r.Cost != nil {
			c := *r.Cost
			r.Cost = &c
		}
		if r.Comparison != nil {
			c := *r.Comparison
			r.Comparison = &c
		}
		if r.Breakdown != nil {
			b := *r.Breakdown
			b.Classes = slices.Clone(r.Breakdown.Classes)
			r.Breakdown = &b
		}
		if r.BadgeSnapshot != nil {
			b := *r.BadgeSnapshot
			r.BadgeSnapshot = &b
		}
		r.Commands = slices.Clone(r.Commands)
		out[i] = r
	}
	return out
}
