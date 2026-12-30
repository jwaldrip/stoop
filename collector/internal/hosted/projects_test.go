package hosted

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

const (
	gitlabHost   = "gitlab.example"
	gitlabReport = "/-/gitlab/gitlab.example/group/app"
	circleTenant = "circleci:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222:github.com~acme~app"
	circleReport = "/-/circleci/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/github.com/acme/app"
	kiteTenant   = "buildkite:33333333-3333-4333-8333-333333333333:44444444-4444-4444-8444-444444444444"
	kiteReport   = "/-/buildkite/33333333-3333-4333-8333-333333333333/44444444-4444-4444-8444-444444444444"
)

type fakeJobs map[string]ciauth.Identity

func (f fakeJobs) Verify(_ context.Context, token string) (ciauth.Identity, error) {
	switch token {
	case "fork":
		return ciauth.Identity{}, ciauth.ErrUntrusted
	case "down":
		return ciauth.Identity{}, errors.New("keys unreachable")
	}
	id, ok := f[token]
	if !ok {
		return ciauth.Identity{}, oidc.ErrInvalid
	}
	return id, nil
}

// fakeGitLab answers for one instance. members maps a reader's token to the
// project paths it may read; a public project needs no token.
type fakeGitLab struct {
	mu       sync.Mutex
	projects map[string]gitlabProject
	members  map[string]map[string]bool
}

func (f *fakeGitLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/oauth/token" {
		if r.PostFormValue("code_verifier") == "" || r.PostFormValue("client_id") != "app-id" || r.PostFormValue("redirect_uri") != "https://reports.stoop.build/auth/gitlab/callback/"+gitlabHost {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": r.PostFormValue("code"), "token_type": "Bearer", "expires_in": 7200})
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token != "" && f.members[token] == nil {
		w.WriteHeader(401)
		return
	}
	if r.URL.Path == "/api/v4/user" {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 5})
		return
	}
	ref, list, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/api/v4/projects/"), "/")
	ref, _ = url.PathUnescape(ref)
	for path, project := range f.projects {
		if ref != path && ref != strconv.FormatInt(project.ID, 10) {
			continue
		}
		member := f.members[token][path]
		if !member && (project.Visibility != "public" || token != "" || list != "") {
			break
		}
		if list != "" {
			_, _ = w.Write([]byte("[]"))
			return
		}
		_ = json.NewEncoder(w).Encode(project)
		return
	}
	w.WriteHeader(404)
}

func (f *fakeGitLab) set(path string, project gitlabProject) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.projects[path] = project
}

func (f *fakeGitLab) revoke(token string, paths map[string]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.members[token] = paths
}

// fakeSources is the GitHub the App is installed on. readers maps a reader's
// token to the repository IDs it sees.
type fakeSources struct {
	installed map[string]int64
	readers   map[string]map[string]int64
}

func (f *fakeSources) SourceRepository(_ context.Context, repo string) (int64, error) {
	if id, ok := f.installed[repo]; ok {
		return id, nil
	}
	return 0, errDenied
}

func (f *fakeSources) ReaderRepository(_ context.Context, repo, token string) (int64, error) {
	if id, ok := f.readers[token][repo]; ok {
		return id, nil
	}
	return 0, errDenied
}

type projectFixture struct {
	t       *testing.T
	h       *Handler
	jobs    fakeJobs
	gitlab  *fakeGitLab
	sources *fakeSources
	// public are the sources anyone can read, and pins what passes holds.
	public map[string]bool
	pins   map[string]string
}

func newProjectFixture(t *testing.T) *projectFixture {
	t.Helper()
	db := hostedDatabase(t)
	h, _, _, _ := fixture(t)
	gitlab := &fakeGitLab{
		projects: map[string]gitlabProject{"group/app": {ID: 42, Visibility: "private", CreatedAt: time.Now().Add(-time.Hour)}},
		members:  map[string]map[string]bool{"member": {"group/app": true}, "stranger": {}},
	}
	server := httptest.NewServer(gitlab)
	t.Cleanup(server.Close)
	public, pins := map[string]bool{}, map[string]string{}
	cfg := Providers{
		GitLab: map[string]string{gitlabHost: "app-id"}, CircleCI: true, Buildkite: true,
		Projects: map[string]bool{"gitlab:gitlab.example:42": true, circleTenant: true, kiteTenant: true},
		Public: func(_ context.Context, source, commit string) (bool, error) {
			return public[source] && (commit == "" || commit == strings.Repeat("b", 40)), nil
		},
		Pin: func(_ context.Context, tenant, source string) (bool, error) {
			if pins[tenant] == "" {
				pins[tenant] = source
			}
			return pins[tenant] == source, nil
		},
	}
	if err := h.EnableProviders(cfg, NewProjectStore(db)); err != nil {
		t.Fatal(err)
	}
	gitlabIdentity := ciauth.Identity{Provider: ciauth.GitLab, Tenant: "gitlab:gitlab.example:42", Source: "gitlab.example/group/app", Visibility: "private", RunID: "100", JobID: "7", SHA: strings.Repeat("a", 40), Ref: "main", Trusted: true}
	second := gitlabIdentity
	second.JobID = "8"
	circle := ciauth.Identity{Provider: ciauth.CircleCI, Tenant: circleTenant, Source: "github.com/acme/app", RunID: "pipeline", JobID: "build", Ref: "refs/heads/main", Trusted: true}
	kite := ciauth.Identity{Provider: ciauth.Buildkite, Tenant: kiteTenant, RunID: "200", JobID: "step", SHA: strings.Repeat("b", 40), Ref: "main", Trusted: true}
	jobs := fakeJobs{"gitlab": gitlabIdentity, "gitlab-second": second, "circle": circle, "kite": kite}
	sources := &fakeSources{
		installed: map[string]int64{"acme/app": 9},
		readers:   map[string]map[string]int64{"user": {"acme/app": 9}},
	}
	h.providers.verifier = jobs
	h.providers.gitlab.(*gitlabClient).origin = func(string) string { return server.URL }
	h.sources = sources
	return &projectFixture{t, h, jobs, gitlab, sources, public, pins}
}

func (f *projectFixture) publish(token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/jobs", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func (f *projectFixture) published(token, body, report string) {
	f.t.Helper()
	w := f.publish(token, body)
	var out struct{ URL string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.URL != reportsOrigin+report {
		f.t.Fatalf("publish %s: %d %s", token, w.Code, w.Body.String())
	}
}

func (f *projectFixture) get(path string, c *http.Cookie) *httptest.ResponseRecorder {
	return request(f.h, "GET", path, nil, c)
}

func (f *projectFixture) runs(path string, c *http.Cookie) []projectRun {
	f.t.Helper()
	w := f.get(path+"/data.json", c)
	var out struct{ Runs []projectRun }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		f.t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
	}
	return out.Runs
}

// signIn completes the GitLab authorization code flow as the reader whose
// token the fake instance issues.
func (f *projectFixture) signIn(token, report string) *http.Cookie {
	f.t.Helper()
	login := f.get("/auth/gitlab/login?host="+gitlabHost+"&return="+url.QueryEscape(report), nil)
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 302 || location.Host != gitlabHost || location.Query().Get("scope") != "read_api" || location.Query().Get("code_challenge") == "" ||
		location.Query().Get("redirect_uri") != "https://reports.stoop.build/auth/gitlab/callback/"+gitlabHost {
		f.t.Fatalf("login: %d %s", login.Code, location)
	}
	done := f.get("/auth/gitlab/callback/"+gitlabHost+"?code="+token+"&state="+url.QueryEscape(location.Query().Get("state")), login.Result().Cookies()[0])
	cookies := done.Result().Cookies()
	if done.Code != 302 || done.Header().Get("Location") != report || len(cookies) == 0 {
		f.t.Fatalf("callback: %d", done.Code)
	}
	return cookies[len(cookies)-1]
}

func jobBody(mode string, seq, commands, skipped int) string {
	n := strconv.Itoa
	return `{"v":1,"mode":"` + mode + `","seq":` + n(seq) + `,"shard":0,"totals":{"commands":` + n(commands) + `,"skipped":` + n(skipped) +
		`,"skipped_shared":0,"would_skip":0,"would_skip_failed":0,"exited_early":0,"ran":` + n(commands-skipped) +
		`,"recorded":0,"unrecorded":0,"failed":0,"untraced":0,"plain":0,"off":0,"lookup_ms":1,"command_ms":2,"saved_ms":3}}`
}

func TestGitLabPrivateReport(t *testing.T) {
	f := newProjectFixture(t)
	f.published("gitlab", jobBody("private", 1, 4, 1), gitlabReport)
	f.published("gitlab", jobBody("private", 2, 6, 2), gitlabReport)
	// A retried or late request adds nothing.
	f.published("gitlab", jobBody("private", 2, 6, 2), gitlabReport)
	f.published("gitlab", jobBody("private", 1, 4, 1), gitlabReport)
	f.published("gitlab-second", jobBody("private", 1, 10, 5), gitlabReport)

	member := f.signIn("member", gitlabReport)
	runs := f.runs(gitlabReport, member)
	if len(runs) != 1 || runs[0].Jobs != 2 || runs[0].Totals.Commands != 16 || runs[0].Totals.Skipped != 7 || runs[0].Totals.SavedMS != 6 {
		t.Fatalf("summed run: %+v", runs)
	}
	if page := f.get(gitlabReport, member); page.Code != 200 || !strings.Contains(page.Body.String(), "gitlab.example/group/app") {
		t.Fatalf("member page: %d", page.Code)
	}

	// Without access the report answers as a project that does not exist.
	missing := "/-/gitlab/gitlab.example/group/nothing"
	for _, reader := range []*http.Cookie{nil, f.signIn("stranger", gitlabReport)} {
		for _, suffix := range []string{"", "/data.json"} {
			private, absent := f.get(gitlabReport+suffix, reader), f.get(missing+suffix, reader)
			want := strings.ReplaceAll(absent.Body.String(), "nothing", "app")
			if private.Code != absent.Code || private.Code == 200 || private.Body.String() != want {
				t.Fatalf("private%s differs from missing: %d %d", suffix, private.Code, absent.Code)
			}
		}
	}

	// Access removed at GitLab applies to the next request.
	f.gitlab.revoke("member", map[string]bool{})
	if w := f.get(gitlabReport+"/data.json", member); w.Code != 404 {
		t.Fatalf("removed member: %d", w.Code)
	}
	f.gitlab.revoke("member", nil)
	if w := f.get(gitlabReport, member); w.Code != 404 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("revoked token kept its session: %d", w.Code)
	}

	// A different project that later takes the name shows nothing of this one.
	f.gitlab.set("group/app", gitlabProject{ID: 43, Visibility: "private"})
	f.gitlab.revoke("member", map[string]bool{"group/app": true})
	if w := f.get(gitlabReport+"/data.json", member); w.Code != 404 {
		t.Fatalf("recreated project: %d", w.Code)
	}
}

func TestGitLabPublicReportFollowsVisibility(t *testing.T) {
	f := newProjectFixture(t)
	id := f.jobs["gitlab"]
	id.Visibility = "public"
	f.jobs["gitlab"] = id
	f.gitlab.set("group/app", gitlabProject{ID: 42, Visibility: "public"})
	f.published("gitlab", jobBody("public", 1, 4, 1), gitlabReport)
	if runs := f.runs(gitlabReport, nil); len(runs) != 1 || runs[0].Totals.Commands != 4 {
		t.Fatalf("anonymous runs: %+v", runs)
	}
	f.gitlab.set("group/app", gitlabProject{ID: 42, Visibility: "private"})
	if w := f.get(gitlabReport+"/data.json", nil); w.Code != 401 {
		t.Fatalf("report still public: %d", w.Code)
	}
	// Once withdrawn, the earlier rows stay unreachable.
	f.gitlab.set("group/app", gitlabProject{ID: 42, Visibility: "public"})
	if w := f.get(gitlabReport+"/data.json", nil); w.Code != 401 {
		t.Fatalf("withdrawn report returned: %d", w.Code)
	}
}

func TestCircleCIReportFollowsSourceAccess(t *testing.T) {
	f := newProjectFixture(t)
	f.published("circle", jobBody("private", 1, 3, 3), circleReport)
	reader := userCookie(t, f.h)
	if runs := f.runs(circleReport, reader); len(runs) != 1 || runs[0].Totals.Skipped != 3 || runs[0].Ref != "refs/heads/main" {
		t.Fatalf("source reader: %+v", runs)
	}
	signedOut := f.get(circleReport, nil)
	if signedOut.Code != 404 || !strings.Contains(signedOut.Body.String(), "Sign in with GitHub") || !strings.Contains(signedOut.Body.String(), "Sign in with GitLab on gitlab.example") {
		t.Fatalf("signed out: %d", signedOut.Code)
	}
	gitlab := f.signIn("member", circleReport)
	if w := f.get(circleReport+"/data.json", gitlab); w.Code != 404 {
		t.Fatalf("GitLab session read a GitHub source: %d", w.Code)
	}
	for name, ids := range map[string]map[string]int64{"no access": {}, "name taken": {"acme/app": 10}} {
		f.sources.readers["user"] = ids
		if w := f.get(circleReport+"/data.json", reader); w.Code != 404 {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
}

func TestBuildkiteReportOnGitLabSource(t *testing.T) {
	f := newProjectFixture(t)
	body := strings.Replace(jobBody("private", 1, 2, 0), `"v":1,`, `"v":1,"source":"git@gitlab.example:group/app.git",`, 1)
	f.published("kite", body, kiteReport)
	member := f.signIn("member", kiteReport)
	if runs := f.runs(kiteReport, member); len(runs) != 1 || runs[0].SHA != strings.Repeat("b", 40) || runs[0].Reported {
		t.Fatalf("member: %+v", runs)
	}
	if w := f.get(kiteReport+"/data.json", f.signIn("stranger", kiteReport)); w.Code != 404 {
		t.Fatalf("stranger: %d", w.Code)
	}
	if w := f.get(kiteReport+"/data.json", userCookie(t, f.h)); w.Code != 404 {
		t.Fatalf("GitHub session read a GitLab source: %d", w.Code)
	}
	f.gitlab.set("group/app", gitlabProject{ID: 43, Visibility: "private"})
	if w := f.get(kiteReport+"/data.json", member); w.Code != 404 {
		t.Fatalf("name taken: %d", w.Code)
	}
}

func TestGitLabCallbackBelongsToOneInstance(t *testing.T) {
	if gitlabCallback("gitlab.com") != "/auth/gitlab/callback" {
		t.Fatal("gitlab.com lost its registered callback")
	}
	f := newProjectFixture(t)
	// Another instance's code, or gitlab.com's path, reaches no exchange.
	for _, path := range []string{"/auth/gitlab/callback", "/auth/gitlab/callback/gitlab.com", "/auth/gitlab/callback/" + gitlabHost + "/x"} {
		login := f.get("/auth/gitlab/login?host="+gitlabHost+"&return="+url.QueryEscape(gitlabReport), nil)
		location, err := url.Parse(login.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		done := f.get(path+"?code=member&state="+url.QueryEscape(location.Query().Get("state")), login.Result().Cookies()[0])
		if done.Code != 400 {
			t.Errorf("%s: %d", path, done.Code)
		}
	}
}

func TestLaterGitLabProjectIsNoSource(t *testing.T) {
	f := newProjectFixture(t)
	body := strings.Replace(jobBody("private", 1, 2, 0), `"v":1,`, `"v":1,"source":"git@gitlab.example:group/app.git",`, 1)
	f.published("kite", body, kiteReport)
	// The path now names a project created after the report was stored.
	f.gitlab.set("group/app", gitlabProject{ID: 43, Visibility: "private", CreatedAt: time.Now().Add(time.Hour)})
	member := f.signIn("member", kiteReport)
	if w := f.get(kiteReport+"/data.json", member); w.Code != 404 {
		t.Fatalf("replacement read the report: %d", w.Code)
	}
	// It pinned nothing, so the original still reads it.
	f.gitlab.set("group/app", gitlabProject{ID: 42, Visibility: "private", CreatedAt: time.Now().Add(-time.Hour)})
	if w := f.get(kiteReport+"/data.json", member); w.Code != 200 {
		t.Fatalf("original: %d %s", w.Code, w.Body)
	}
}

func TestBuildkiteReportsShareOnePin(t *testing.T) {
	f := newProjectFixture(t)
	body := func(source string) string {
		return strings.Replace(jobBody("private", 1, 2, 0), `"v":1,`, `"v":1,"source":"`+source+`",`, 1)
	}
	// Passes pinned another source first.
	f.pins[kiteTenant] = "github.com/acme/other"
	if w := f.publish("kite", body("github.com/acme/app")); w.Code != 403 || !strings.Contains(w.Body.String(), `"source"`) {
		t.Fatalf("another source: %d %s", w.Code, w.Body)
	}
	delete(f.pins, kiteTenant)
	f.published("kite", body("github.com/acme/app"), kiteReport)
	if f.pins[kiteTenant] != "github.com/acme/app" {
		t.Fatalf("pinned %q", f.pins[kiteTenant])
	}
	f.h.providers.Pin = nil
	if w := f.publish("kite", body("github.com/acme/app")); w.Code != 403 {
		t.Fatalf("without a pin: %d", w.Code)
	}
}

func TestAskedForPublicReport(t *testing.T) {
	f := newProjectFixture(t)
	const source = "github.com/acme/app"
	// Nothing is public unasked.
	f.public[source] = true
	f.published("circle", jobBody("private", 1, 2, 0), circleReport)
	if w := f.get(circleReport+"/data.json", nil); w.Code != 401 {
		t.Fatalf("private report: %d", w.Code)
	}
	kite := func(seq int) string {
		return strings.Replace(jobBody("public", seq, 2, 0), `"v":1,`, `"v":1,"source":"`+source+`",`, 1)
	}
	// A public report needs no installation on its source.
	delete(f.sources.installed, "acme/app")
	f.published("circle", jobBody("public", 1, 3, 0), circleReport)
	f.published("kite", kite(1), kiteReport)
	for _, path := range []string{circleReport, kiteReport} {
		if runs := f.runs(path, nil); len(runs) != 1 {
			t.Fatalf("%s: %+v", path, runs)
		}
	}
	// Buildkite signs no source, so its signed commit must be in the public one.
	id := f.jobs["kite"]
	id.SHA = strings.Repeat("c", 40)
	f.jobs["elsewhere"] = id
	if w := f.publish("elsewhere", kite(2)); w.Code != 403 || !strings.Contains(w.Body.String(), "visibility") {
		t.Fatalf("unheld commit: %d %s", w.Code, w.Body)
	}
	// A source turned private withdraws the report at the next view.
	f.public[source] = false
	if w := f.get(circleReport+"/data.json", nil); w.Code != 401 {
		t.Fatalf("still public: %d", w.Code)
	}
	f.public[source] = true
	if w := f.get(circleReport+"/data.json", nil); w.Code != 401 {
		t.Fatalf("withdrawn report returned: %d", w.Code)
	}
}

func TestRevokedReaderCannotTellReportsApart(t *testing.T) {
	f := newProjectFixture(t)
	f.published("circle", jobBody("private", 1, 2, 0), circleReport)
	missing := strings.Replace(circleReport, "acme/app", "acme/none", 1)
	gitlabReader := f.signIn("member", circleReport)
	f.gitlab.revoke("member", nil)
	github := userCookie(t, f.h)
	f.h.GitHub.(*fakeGitHub).errorUser = errUnauthorized
	for name, cookie := range map[string]*http.Cookie{"github": github, "gitlab": gitlabReader} {
		for _, suffix := range []string{"", "/data.json"} {
			found, absent := f.get(circleReport+suffix, cookie), f.get(missing+suffix, cookie)
			same := func(s string) string { return strings.ReplaceAll(s, "acme%2Fnone", "acme%2Fapp") }
			if found.Code != absent.Code || found.Body.String() != same(absent.Body.String()) || fmt.Sprint(found.Result().Cookies()) != fmt.Sprint(absent.Result().Cookies()) {
				t.Errorf("%s%s: %d %q != %d %q", name, suffix, found.Code, found.Result().Cookies(), absent.Code, absent.Result().Cookies())
			}
		}
	}
}

func TestOlderTokenCannotTakeAName(t *testing.T) {
	store := NewProjectStore(hostedDatabase(t))
	ctx := t.Context()
	const source = "gitlab.example/group/app"
	project := func(id string, issued int64) Project {
		return Project{Tenant: "gitlab:gitlab.example:" + id, Source: source, SourceID: id, Mode: "private", Visibility: "private", IssuedAt: issued}
	}
	publish := func(p Project) {
		t.Helper()
		if err := store.PublishJob(ctx, p, JobRecord{Run: "1", Job: "1", Seq: p.IssuedAt, UpdatedAt: p.IssuedAt}); err != nil {
			t.Fatal(err)
		}
	}
	holder := func() string {
		t.Helper()
		p, err := store.ProjectByName(ctx, source)
		if err != nil {
			t.Fatal(err)
		}
		return p.SourceID
	}
	publish(project("1", 10))
	publish(project("2", 20))
	old := project("1", 15)
	old.Mode = "public" // Forces the shared documents to be rewritten.
	old.Visibility = "public"
	publish(old)
	if got := holder(); got != "2" {
		t.Fatalf("an older token took the name: %s", got)
	}
	stale, err := store.Project(ctx, old.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithdrawProject(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if got := holder(); got != "2" {
		t.Fatalf("withdrawing took another's name: %s", got)
	}
}

func TestDataNamedProjectIsRefused(t *testing.T) {
	f := newProjectFixture(t)
	id := f.jobs["gitlab"]
	id.Source = "gitlab.example/group/data.json"
	f.jobs["named"] = id
	if w := f.publish("named", jobBody("private", 1, 1, 0)); w.Code != 403 || !strings.Contains(w.Body.String(), `"source"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestJobReportRefusals(t *testing.T) {
	f := newProjectFixture(t)
	with := func(name string, change func(*ciauth.Identity)) string {
		id := f.jobs["gitlab"]
		change(&id)
		f.jobs[name] = id
		return name
	}
	source := func(value string) string {
		return strings.Replace(jobBody("private", 1, 1, 0), `"v":1,`, `"v":1,"source":"`+value+`",`, 1)
	}
	ok := jobBody("private", 1, 1, 0)
	for _, tc := range []struct {
		name, token, body string
		status            int
		refusal           string
	}{
		{"no token", "", ok, 401, ""},
		{"bad token", "unknown", ok, 401, ""},
		{"keys unreachable", "down", ok, 503, ""},
		{"fork", "fork", ok, 403, "untrusted"},
		{"read only job", with("read-only", func(id *ciauth.Identity) { id.Trusted = false }), ok, 403, "untrusted"},
		{"GitHub", with("actions", func(id *ciauth.Identity) { id.Provider = ciauth.GitHub }), ok, 403, "provider"},
		{"not admitted", with("other", func(id *ciauth.Identity) { id.Tenant = "gitlab:gitlab.example:99" }), ok, 403, "tenant"},
		{"private project, public report", "gitlab", jobBody("public", 1, 1, 0), 403, "visibility"},
		{"CircleCI public report", "circle", jobBody("public", 1, 1, 0), 403, "visibility"},
		{"other instance", with("elsewhere", func(id *ciauth.Identity) { id.Source = "evil.example/group/app" }), ok, 403, "source"},
		{"App not installed", with("uninstalled", func(id *ciauth.Identity) {
			*id = f.jobs["circle"]
			id.Source = "github.com/acme/secret"
		}), ok, 403, "source"},
		{"Buildkite source host", "kite", source("https://bitbucket.org/acme/app.git"), 403, "source"},
		{"Buildkite no source", "kite", ok, 403, "source"},
		{"CircleCI fork source", with("circle-fork", func(id *ciauth.Identity) {
			*id = f.jobs["circle"]
			id.Source = "github.com/outsider/app"
			id.Tenant = strings.Replace(circleTenant, "~acme~", "~outsider~", 1)
		}), ok, 403, "tenant"},
		{"signed source overridden", "gitlab", source("gitlab.example/group/app"), 400, ""},
		{"unknown field", "gitlab", `{"v":1,"tenant":"x"}`, 400, ""},
		{"no job", with("jobless", func(id *ciauth.Identity) { id.JobID = "" }), ok, 422, ""},
	} {
		w := f.publish(tc.token, tc.body)
		if w.Code != tc.status || (tc.refusal != "" && !strings.Contains(w.Body.String(), `"`+tc.refusal+`"`)) {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
	}
	// Nothing refused above may have left a report behind.
	member := f.signIn("member", gitlabReport)
	if w := f.get(gitlabReport+"/data.json", member); w.Code != 404 {
		t.Fatalf("refused publish stored a report: %d", w.Code)
	}
	f.h.PublishAccepted = false
	if w := f.publish("gitlab", ok); w.Code != 410 {
		t.Fatalf("publication off: %d", w.Code)
	}
}

func TestProvidersAreOffUnlessConfigured(t *testing.T) {
	h, _, _, _ := fixture(t)
	if err := h.EnableProviders(Providers{Projects: map[string]bool{circleTenant: true}}, nil); err != nil {
		t.Fatal(err)
	}
	if w := request(h, "POST", "/v1/jobs", strings.NewReader("{}"), nil); w.Code != 410 {
		t.Fatalf("jobs: %d", w.Code)
	}
	for _, path := range []string{gitlabReport, circleReport, "/auth/gitlab/login?host=gitlab.example&return=" + url.QueryEscape(gitlabReport), "/auth/login?return=" + url.QueryEscape(circleReport)} {
		if w := request(h, "GET", path, nil, nil); w.Code != 404 && w.Code != 400 {
			t.Fatalf("%s served: %d", path, w.Code)
		}
	}
}
