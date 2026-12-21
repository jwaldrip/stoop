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
	mu                   sync.Mutex
	nonces               map[string]time.Time
	records              []RunRecord
	listErr              error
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

func (f *fakeStore) List(_ context.Context, _ Repository, _ string, limit int) ([]RunRecord, string, error) {
	if f.listErr != nil {
		return nil, "", f.listErr
	}
	if f.err != nil {
		return nil, "", f.err
	}
	if f.records != nil {
		rows := f.records
		if len(rows) > limit {
			rows = rows[:limit]
		}
		return rows, f.next, nil
	}
	return []RunRecord{f.rec}, "", nil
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
	recent                       map[string]githubRun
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

func (f *fakeGitHub) History(_ context.Context, _ string, token string) (map[string]githubRun, error) {
	if f.actionsToken != "" && token != f.actionsToken {
		return nil, errDenied
	}
	return f.recent, f.errorActions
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
		if strings.HasSuffix(path, ".json") {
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
		if w := request(h, "GET", path, nil, cookie); w.Code != 404 {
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
					if strings.HasSuffix(path, "/data.json") {
						expected = http.StatusUnauthorized
					}
					if w := request(h, "GET", path, nil, nil); w.Code != expected {
						t.Fatalf("%s signed out: %d", path, w.Code)
					}
				}
				if w := request(h, "GET", path, nil, cookie); w.Code != 404 || w.Body.String() != "Not Found\n" {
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
	g.recent = map[string]githubRun{"1000/1": bad, "1001/1": g.runs["1001/1"]}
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
			if w := request(h, "GET", p, nil, cookie); w.Code != 404 {
				t.Fatalf("signed-in missing %s: %d", p, w.Code)
			}
			w := request(h, "GET", p, nil, nil)
			if strings.HasSuffix(p, ".json") && w.Code != 401 {
				t.Fatalf("anonymous missing JSON: %d", w.Code)
			}
			if !strings.HasSuffix(p, ".json") && (w.Code != 302 || !strings.HasPrefix(w.Header().Get("Location"), "/auth/login?return=")) {
				t.Fatalf("anonymous missing HTML: %d", w.Code)
			}
		}
	}
	if g.calls != 0 || len(g.runCalls) != 0 || s.withdrawn {
		t.Fatal("missing or removed history reached GitHub or changed the store")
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
