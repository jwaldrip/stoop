package hosted

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A compact read and its command reads are deliberately separate. An
// unauthorized request must reach neither, even on a warm cache.
type projectPageStore struct {
	ProjectStore
	project            Project
	rows               []JobRecord
	commands           map[string][]Command
	reads, legacyReads int
	batches            [][]string
	detailErr          error
}

func (s *projectPageStore) Project(_ context.Context, tenant string) (Project, error) {
	if tenant != s.project.Tenant {
		return Project{}, ErrNotFound
	}
	return s.project, nil
}

func (s *projectPageStore) Rows(_ context.Context, p Project) ([]JobRecord, error) {
	s.reads++
	if p.Generation != s.project.Generation {
		return nil, ErrNotFound
	}
	return s.rows, nil
}

func (s *projectPageStore) Jobs(_ context.Context, _ Project, n int) ([]JobRecord, bool, error) {
	s.legacyReads++
	return s.rows[:min(len(s.rows), n)], len(s.rows) > n, nil
}

func (s *projectPageStore) Detail(_ context.Context, p Project, ids []string) (map[string][]Command, error) {
	s.batches = append(s.batches, ids)
	if p.Generation != s.project.Generation {
		return nil, ErrNotFound
	}
	out := make(map[string][]Command)
	for _, id := range ids {
		out[id] = s.commands[id]
	}
	return out, s.detailErr
}

const projectListJSON = circleReport + "/data.json?view=report"

func projectPageFixture(t *testing.T, n int) (*Handler, *projectPageStore, *http.Cookie) {
	t.Helper()
	h, _, _, _ := fixture(t)
	s := &projectPageStore{
		project:  Project{Tenant: circleTenant, Source: "github.com/acme/app", Mode: "private", SourceID: "9", Generation: "one"},
		commands: map[string][]Command{},
	}
	h.providers = &providers{store: s, Providers: Providers{
		CircleCI: true, Buildkite: true, Bitbucket: true,
		GitLab: map[string]string{gitlabHost: "client"}, Projects: map[string]bool{circleTenant: true},
	}}
	h.sources = &fakeSources{readers: map[string]map[string]int64{"user": {"acme/app": 9}, "user-token": {"acme/app": 9}}}
	// Keep every recent row in one full UTC day, away from midnight and
	// from the 30-day boundary. The oldest two in a long list fall outside.
	base := (time.Now().Unix()/secondsPerDay-2)*secondsPerDay + 3600
	for i := range n {
		at := base - int64(i)
		if i >= 43 {
			at -= 35 * secondsPerDay
		}
		id := fmt.Sprintf("%08x-abcd-4000-8111-111111111111", i+1)
		j := JobRecord{
			ID: "doc-" + strconv.Itoa(i), Run: id, Job: "build", Seq: 1, StartedAt: at, UpdatedAt: at + 1,
			RefKind: "branch", Ref: "refs/heads/main", Listed: true,
			Totals: JobTotals{Commands: 1, Skipped: 1, SkippedShared: 1, SavedMS: 900}, Comparison: &Comparison{WithoutMS: 1000, Matched: 1},
		}
		if i == 42 {
			j.RefKind, j.Ref, j.PR = "pull_request", "refs/heads/Cache+perf", new(int64(842))
			j.SHA, j.Reported = strings.Repeat("c", 40), true
		}
		s.rows = append(s.rows, j)
		s.commands[j.ID] = []Command{{Cmd: fmt.Sprintf("%032x", i+1), Decision: "skip", WithoutMS: new(int64(1000)), WithMS: new(int64)}}
	}
	return h, s, userCookie(t, h)
}

func projectPageJSON(t *testing.T, h *Handler, c *http.Cookie, path, search string) projectReport {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.AddCookie(c)
	if search != "" {
		r.Header.Set("X-Stoop-Search", url.PathEscape(search))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var page projectReport
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != 200 || page.Schema != "stoop.project.history/2" {
		t.Fatalf("%s: %d (%v) %.250s", path, w.Code, err, w.Body.String())
	}
	return page
}

func TestProjectReportPagesAndSearch(t *testing.T) {
	h, s, c := projectPageFixture(t, 45)
	for i, n := range []int{20, 20, 5} {
		p := projectPageJSON(t, h, c, projectListJSON+"&page="+strconv.Itoa(i+1), "")
		a, recent := p.Summary.All, p.Summary.Last30
		if p.Page != i+1 || p.Pages != 3 || len(p.Rows) != n || p.Summary.Kept != 45 || a.Runs != 45 || a.Commands != 45 || a.Realized != 45000 ||
			a.Unpriced != 45000 || a.Dark != 0 || a.Attention != 0 || *a.NetMS != 40500 || *a.Shared != 45 || recent.Runs != 43 || *recent.NetMS != 38700 || *recent.Shared != 43 ||
			len(p.Summary.Days) != 2 || *p.Summary.Days[0].Totals.Shared != 2 || *p.Summary.Days[0].Totals.NetMS != 1800 || len(p.Summary.Workflows) != 0 {
			t.Fatalf("page %d: %d/%d, %d rows, summary %+v", i+1, p.Page, p.Pages, len(p.Rows), p.Summary)
		}
		if len(s.batches) != i+1 || len(s.batches[i]) != n {
			t.Fatalf("page %d command reads: %v", i+1, s.batches)
		}
		for j, row := range p.Rows {
			job := s.rows[20*i+j]
			if row.Key != job.Run || row.Detail != "all" || len(row.Commands) != 1 || row.Commands[0].Cmd != s.commands[job.ID][0].Cmd || row.URL == nil || !strings.HasSuffix(*row.URL, "/"+job.Run) {
				t.Fatalf("page %d row %d: %+v", i+1, j, row)
			}
		}
	}
	wanted := s.rows[42].Run
	for _, q := range []string{wanted, strings.ToUpper(wanted[:8]), "Cache+PERF", "CcCc", "#842", "!842"} {
		p := projectPageJSON(t, h, c, projectListJSON+"&page=9", q)
		if p.Query.Q != q || p.Page != 1 || p.Pages != 1 || len(p.Rows) != 1 || p.Rows[0].Key != wanted || !p.Rows[0].CommitReported || p.Summary.Kept != 45 || *p.Summary.All.Shared != 1 || *p.Summary.All.NetMS != 900 {
			t.Fatalf("search %q returned %+v", q, p)
		}
	}
	filtered := projectPageJSON(t, h, c, projectListJSON+"&source=pull_request", "")
	if len(filtered.Rows) != 1 || filtered.Rows[0].Key != wanted || filtered.Summary.All.Runs != 1 || *filtered.Summary.Last30.NetMS != 900 || *filtered.Summary.Days[0].Totals.Shared != 1 {
		t.Fatalf("source filter: %+v", filtered)
	}
	for _, q := range []string{strconv.FormatInt(filtered.Rows[0].Run.ID, 10), strings.Repeat("0", 40), "missing"} {
		p := projectPageJSON(t, h, c, projectListJSON, q)
		if len(p.Rows) != 0 || p.Page != 1 || p.Pages != 1 || *p.Summary.All.NetMS != 0 || *p.Summary.Last30.Shared != 0 {
			t.Fatalf("synthetic or absent search %q matched %d rows", q, len(p.Rows))
		}
	}
	for _, path := range []string{projectListJSON + "&page=0", projectListJSON + "&page=1&page=2", projectListJSON + "&workflow=1", projectListJSON + "&q=private"} {
		if w := request(h, "GET", path, nil, c); w.Code != 400 {
			t.Fatalf("bad query %s: %d", path, w.Code)
		}
	}
	// The original feed must still be closed to additions for exact-shape readers.
	w := request(h, "GET", circleReport+"/data.json", nil, c)
	var old struct {
		Schema, Source, Mode string
		Runs                 []projectRun
		Truncated            bool
	}
	d := json.NewDecoder(w.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&old); err != nil || old.Schema != "stoop.project.history/1" || old.Source != "github.com/acme/app" || len(old.Runs) != 45 || old.Truncated || s.legacyReads != 1 {
		t.Fatalf("legacy feed: %d %v %+v", w.Code, err, old)
	}
}

func TestProjectReportDoesNotPublishInternalIDs(t *testing.T) {
	h, store, member := projectPageFixture(t, 1)
	w := request(h, "GET", projectListJSON, nil, member)
	var page struct {
		Rows []struct {
			Key string         `json:"key"`
			Run map[string]any `json:"run"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Rows) != 1 || page.Rows[0].Key != store.rows[0].Run {
		t.Fatalf("lost the provider key: %d %v", w.Code, err)
	}
	for _, field := range []string{"id", "attempt", "workflow_id", "head_sha"} {
		if v, ok := page.Rows[0].Run[field]; !ok || v != nil {
			t.Errorf("missing %s should be null, got %v (present: %t)", field, v, ok)
		}
	}
	store.rows[0].Run, store.rows[0].SHA = "123", strings.Repeat("f", 40)
	list := projectPageJSON(t, h, member, projectListJSON, "")
	if list.Rows[0].Run.ID != 123 || list.Rows[0].Run.HeadSHA != store.rows[0].SHA {
		t.Fatal("known run number or commit suppressed")
	}
}

func TestProjectReportAccessAndRunHandoff(t *testing.T) {
	h, s, reader := projectPageFixture(t, 1)
	key := s.rows[0].Run
	detail := circleReport + "/-/runs/" + key
	missing := strings.Replace(circleReport, "/acme/app", "/acme/none", 1)
	for _, cookie := range []*http.Cookie{nil, reader} {
		h.sources.(*fakeSources).readers["user"] = map[string]int64{"acme/app": 10}
		for _, suffix := range []string{"/data.json?view=report&page=2", "/data.json?view=report&page=bad", "/-/runs/" + key, "/-/runs/" + key + "/data.json", "/-/runs/123/data.json"} {
			private := request(h, "GET", circleReport+suffix, nil, cookie)
			absent := request(h, "GET", missing+suffix, nil, cookie)
			want := 404
			if cookie == nil && strings.Contains(suffix, "data.json") {
				want = 401
			}
			if private.Code != want || absent.Code != want || private.Body.String() != strings.ReplaceAll(absent.Body.String(), "acme%2Fnone", "acme%2Fapp") || s.reads != 0 || s.legacyReads != 0 || len(s.batches) != 0 {
				t.Fatalf("unauthorized %s: %d vs %d, %d scans %d batches", suffix, private.Code, absent.Code, s.reads, len(s.batches))
			}
		}
	}
	signIn := "/auth/login?return=" + url.QueryEscape(detail)
	if w := request(h, "GET", detail, nil, nil); !strings.Contains(w.Body.String(), signIn) {
		t.Fatalf("no run return in sign-in page: %d", w.Code)
	}
	login := request(h, "GET", signIn, nil, nil)
	where, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 302 || where.Host != "github.com" || where.Query().Get("state") == "" {
		t.Fatalf("login: %d %v", login.Code, err)
	}
	callback := request(h, "GET", "/auth/callback?code=member&state="+url.QueryEscape(where.Query().Get("state")), nil, login.Result().Cookies()[0])
	if callback.Code != 302 || callback.Header().Get("Location") != detail {
		t.Fatalf("callback: %d %q", callback.Code, callback.Header().Get("Location"))
	}
	cookies := callback.Result().Cookies()
	c := cookies[len(cookies)-1]
	w := request(h, "GET", detail+"/data.json", nil, c)
	var run projectRunPage
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil || w.Code != 200 || run.Schema != "stoop.project.run/1" || run.Mode != "private" || run.Next != nil || run.Provider.Path != circleReport || run.Provider.SignIn != signIn || len(run.Rows) != 1 || run.Rows[0].Key != key || len(run.Rows[0].Commands) != 1 {
		t.Fatalf("detail: %d %v %+v", w.Code, err, run)
	}
	for _, path := range []string{circleReport, detail} {
		page := request(h, "GET", path, nil, c)
		if page.Code != 200 || !strings.Contains(page.Body.String(), `id="stoop-data"`) || !strings.Contains(page.Body.String(), key) || page.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("dashboard %s: %d %.200s", path, page.Code, page.Body.String())
		}
	}
	if w := request(h, "GET", circleReport+"/-/runs/123/data.json", nil, c); w.Code != 404 {
		t.Fatalf("absent run: %d", w.Code)
	}
}

func TestProjectRunPairsLegacyCostsAndParallelJobs(t *testing.T) {
	signed, claimed := strings.Repeat("a", 40), strings.Repeat("b", 40)
	jobs := []*JobRecord{
		{
			Run: "17", Job: "matrix", Shard: 1, UpdatedAt: 110, StartedAt: 95, RefKind: "pull_request", PR: new(int64(17)), SHA: claimed, Reported: true, Ref: "feature", Facts: &runFacts{Conclusion: "running", Jobs: &jobFacts{Total: 25, NotRun: 6}},
			Totals: JobTotals{Commands: 2, Skipped: 1, SkippedShared: 1, SavedMS: 40}, Comparison: &Comparison{Matched: 2, WithoutMS: 100, WithMS: 40}, Rate: new(int64(1000)),
		},
		{Run: "17", Job: "matrix", UpdatedAt: 105, StartedAt: 80, RefKind: "pull_request", Totals: JobTotals{Commands: 1, ExitedEarly: 1, SavedMS: 20}, Comparison: &Comparison{Matched: 1, WithoutMS: 50, WithMS: 10}},
		{Run: "17", Job: "free", UpdatedAt: 104, StartedAt: 90, Totals: JobTotals{Commands: 1, Skipped: 1, SavedMS: 5}, Comparison: &Comparison{Matched: 1, WithoutMS: 60}, Rate: new(int64)},
		{Run: "17", Job: "zero", UpdatedAt: 103, StartedAt: 90, Totals: JobTotals{Commands: 1}, Comparison: &Comparison{Matched: 1}},
		{Run: "17", Job: "failed", UpdatedAt: 102, StartedAt: 90, Totals: JobTotals{Commands: 1, Failed: 1}, Comparison: &Comparison{Unmatched: 1}},
		{Run: "17", Job: "legacy", UpdatedAt: 100, SHA: signed, Totals: JobTotals{Commands: 3, Skipped: 3, SkippedShared: 2, SavedMS: 75}},
	}
	row := foldProjectRun(jobs, "private")
	if err := validateProjectRow(&row); err != nil {
		t.Fatal(err)
	}
	if row.Run.StartedAt != 80 || row.Run.UpdatedAt != 110 || row.Commit == nil || *row.Commit != signed || row.CommitReported || !row.Snapshot || row.Facts.Jobs.NotRun != 6 ||
		row.Totals != (Totals{Jobs: 5, Tracked: 5, Commands: 9, Skipped: 5, ExitedEarly: 1, Ran: 3, Failed: 1}) || row.Shared != 3 || row.NetMS != 140 ||
		*row.Comparison != (Comparison{Matched: 5, Unmatched: 4, WithoutMS: 210, WithMS: 50}) || row.Savings != (Savings{RealizedMS: 160, PostLaunchMS: 160, Unknown: 4}) ||
		*row.Cost != (Cost{Rates: "job-rates/1", USDMicros: 1, PricedMS: 120, UnpricedMS: 40}) || row.Breakdown.Jobs != (JobOutcomes{Full: 1, Stooped: 2, Mixed: 1, Other: 1}) {
		t.Fatalf("combined: %+v comparison=%+v cost=%+v jobs=%+v", row, row.Comparison, row.Cost, row.Breakdown.Jobs)
	}
	legacy := foldProjectRun(jobs[5:], "private")
	if legacy.Comparison != nil || legacy.Savings != (Savings{}) || legacy.Shared != 2 || legacy.NetMS != 75 || legacy.Run.StartedAt != 100 || legacy.Detail != "none" || legacy.Commands != nil {
		t.Fatalf("invented legacy timing: %+v", legacy)
	}
	for _, j := range jobs[:2] {
		j.Comparison = &Comparison{WithoutMS: 31, Matched: j.Totals.Commands}
		j.Rate = new(int64(1000))
	}
	if cost := foldProjectRun(jobs[:2], "private").Cost; cost.PricedMS != 62 || cost.USDMicros != 0 {
		t.Fatalf("rounded the sum: %+v", cost)
	}
	jobs[0].Comparison.WithoutMS, jobs[0].Rate = maxMilliseconds, new(int64(10000000))
	if cost := foldProjectRun(jobs[:1], "private").Cost; cost.USDMicros != 720000000000000 {
		t.Fatalf("large job: %+v", cost)
	}
}

func TestProjectReportIncludesLegacyBeyondTheFeedWindow(t *testing.T) {
	h, s, c := projectPageFixture(t, 1001)
	delete(h.providers.Projects, circleTenant)
	h.Admission.Open = true
	for i := range s.rows {
		j := &s.rows[i]
		j.Comparison, j.StartedAt, j.Listed, j.RefKind = nil, 0, false, ""
	}
	page := projectPageJSON(t, h, c, projectListJSON+"&page=51", "")
	a := page.Summary.All
	if page.Pages != 51 || len(page.Rows) != 1 || page.Rows[0].Key != s.rows[1000].Run || a.Left != 1001 ||
		a.Runs != 1001 || a.Measured != 0 || a.Realized != 0 || a.Gappy != 0 || *a.Shared != 1001 || *a.NetMS != 900900 ||
		*page.Summary.Last30.NetMS != 38700 || len(s.batches) != 0 {
		t.Fatalf("retained legacy window: %d pages %+v", page.Pages, a)
	}
	w := request(h, "GET", circleReport+"/data.json", nil, c)
	var feed struct {
		Runs      []projectRun
		Truncated bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &feed); err != nil || !feed.Truncated || len(feed.Runs) != 100 || s.legacyReads != 1 {
		t.Fatalf("bare JSON lost its own window: %d %v %d rows", w.Code, err, len(feed.Runs))
	}
}

func TestProjectReportGenerationAndReadBudget(t *testing.T) {
	h, s, c := projectPageFixture(t, 1)
	delete(h.providers.Projects, circleTenant)
	h.Admission.Open = true
	first := projectPageJSON(t, h, c, projectListJSON, "")
	changed := s.rows[0]
	changed.Seq, changed.Totals.Commands, changed.Comparison = 2, 2, &Comparison{Matched: 2, WithoutMS: 1500, WithMS: 500}
	s.rows = []JobRecord{changed}
	s.commands[changed.ID] = append(s.commands[changed.ID], Command{Cmd: strings.Repeat("b", 32), Decision: "run", WithoutMS: new(int64(500)), WithMS: new(int64(500))})
	again := projectPageJSON(t, h, c, projectListJSON, "")
	if first.Summary.All.Commands != 1 || again.Summary.All.Commands != 1 || len(again.Rows[0].Commands) != 1 || s.reads != 1 || len(s.batches) != 2 {
		t.Fatalf("mixed old totals with new commands: %+v", again)
	}
	s.project.Generation = "two"
	fresh := projectPageJSON(t, h, c, projectListJSON, "")
	if s.reads != 2 || fresh.Summary.All.Commands != 2 || fresh.Summary.All.Jobs != 1 || len(fresh.Rows[0].Commands) != 2 {
		t.Fatalf("generation reused old rows: %+v", fresh)
	}
	delete(h.sources.(*fakeSources).readers, "user")
	if w := request(h, "GET", projectListJSON, nil, c); w.Code != 404 || len(s.batches) != 3 {
		t.Fatalf("cached read after revocation: %d", w.Code)
	}
	h.sources.(*fakeSources).readers["user"] = map[string]int64{"acme/app": 9}
	s.detailErr = ErrNotFound
	if w := request(h, "GET", projectListJSON, nil, c); w.Code != 404 || strings.Contains(w.Body.String(), changed.Run) {
		t.Fatalf("generation changed mid-read: %d", w.Code)
	}
	h.limits["unlisted-scans"] = window{start: time.Now(), count: unlistedScans}
	if w := request(h, "GET", projectListJSON, nil, c); w.Code != 429 || len(s.batches) != 4 {
		t.Fatalf("exhausted detail budget: %d", w.Code)
	}
	s.project.Generation = "three"
	if w := request(h, "GET", projectListJSON, nil, c); w.Code != 429 || s.reads != 2 {
		t.Fatalf("exhausted scan budget: %d", w.Code)
	}
}

func TestProjectReportBoundsCommandHydration(t *testing.T) {
	h, s, c := projectPageFixture(t, 7)
	key := s.rows[0].Run
	for i := range 5 {
		j := &s.rows[i]
		j.Run, j.Job = key, strconv.Itoa(i)
		j.Totals = JobTotals{Commands: 256, Skipped: 256}
		j.Comparison = &Comparison{Matched: 256, WithoutMS: 256000}
		for len(s.commands[j.ID]) < 256 {
			s.commands[j.ID] = append(s.commands[j.ID], s.commands[j.ID][0])
		}
	}
	s.rows[6].Run, s.rows[6].Job, s.rows[6].Listed = s.rows[5].Run, "no-detail", false
	page := projectPageJSON(t, h, c, projectListJSON, "")
	if len(page.Rows) != 2 || page.Rows[0].Detail != "page" || page.Rows[0].Commands != nil || page.Rows[1].Detail != "some" || len(page.Rows[1].Commands) != 1 || len(s.batches) != 1 || len(s.batches[0]) != 1 || s.batches[0][0] != s.rows[5].ID {
		t.Fatalf("batch: %v, rows: %+v", s.batches, page.Rows)
	}
	w := request(h, "GET", circleReport+"/-/runs/"+key+"/data.json", nil, c)
	var view projectRunPage
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Rows) != 1 {
		t.Fatalf("run page: %d %v", w.Code, err)
	}
	row := view.Rows[0]
	if row.Detail != "some" || !row.Truncated || len(row.Commands) != 1024 || row.Totals.Commands != 1280 || row.Savings.RealizedMS != 1280000 || len(s.batches) != 2 || len(s.batches[1]) != 4 {
		t.Fatalf("detail %s, %d commands, totals %+v, reads %v", row.Detail, len(row.Commands), row.Totals, s.batches)
	}
}
