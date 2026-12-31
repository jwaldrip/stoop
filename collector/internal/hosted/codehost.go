package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/reportentry"
)

const (
	reportsOrigin      = "https://reports.stoop.build"
	gitlabCallbackPath = "/auth/gitlab/callback"
	// The original data.json feed has a bounded window.
	projectRows = 1000
	projectRuns = 100
)

// gitlabCallback is the path a GitLab instance returns a sign-in to. Every
// instance has its own, so no instance can hand its code to another.
// gitlab.com keeps the path its application already registered.
func gitlabCallback(host string) string {
	if host == "gitlab.com" {
		return gitlabCallbackPath
	}
	return gitlabCallbackPath + "/" + host
}

// githubSources reads the GitHub repository a CircleCI or Buildkite project
// builds: once as the App to pin it, then with each reader's own token.
type githubSources interface {
	SourceRepository(ctx context.Context, repo string) (int64, error)
	ReaderRepository(ctx context.Context, repo, token string) (int64, error)
}

// projectView serves one project outside GitHub.
func (h *Handler) projectView(w http.ResponseWriter, r *http.Request, route projectRoute) {
	if !h.providers.serves(route) {
		fail(w, 404)
		return
	}
	// Finding a report reads the store, so anyone not signed in shares a budget
	// unless the address names a listed project.
	if _, err := h.Sessions.read(r, "session"); err != nil && !h.providers.Projects[route.tenant()] &&
		!h.permit("signed-out-lookups", signedOutLookups) {
		fail(w, 429)
		return
	}
	switch route.Provider {
	case ciauth.GitLab:
		h.gitlabView(w, r, route)
	case ciauth.Bitbucket:
		h.bitbucketView(w, r, route)
	default:
		h.sourceView(w, r, route)
	}
}

// gitlabView asks GitLab about the path before looking at what is stored, so
// a reader without access and a missing project take the same path.
func (h *Handler) gitlabView(w http.ResponseWriter, r *http.Request, route projectRoute) {
	p, ctx := h.providers, r.Context()
	project, err := p.store.ProjectByName(ctx, route.Host+"/"+route.Path)
	if err != nil && !errors.Is(err, ErrNotFound) {
		fail(w, 503)
		return
	}
	admitted, listed := h.admits(project.Tenant)
	found := err == nil && admitted
	if found && project.Mode == "public" {
		if !h.permitView(listed) || !h.permit("project:"+project.Tenant, 200) {
			fail(w, 429)
			return
		}
		id := project.Tenant[strings.LastIndexByte(project.Tenant, ':')+1:]
		var public *publicGitLabReport
		if route.Host == "gitlab.com" {
			include := (!route.JSON || route.Run != "" || r.URL.Query().Has("view")) && h.permit("pipeline-facts:"+project.Tenant, 60)
			public, err = p.gitlab.PublicReport(ctx, id, route.Path, route.Run, include)
		} else {
			var live gitlabProject
			live, err = p.gitlab.Project(ctx, route.Host, "", id)
			if err == nil && (live.Visibility != "public" || strconv.FormatInt(live.ID, 10) != id) {
				err = errDenied
			}
		}
		if err == nil {
			h.renderProject(w, r, route, project, public)
			return
		}
		if !errors.Is(err, errDenied) || p.store.WithdrawProject(ctx, project) != nil {
			fail(w, 503)
			return
		}
		found = false
	}
	session, err := h.Sessions.read(r, "session")
	if err != nil || session.Provider != string(ciauth.GitLab) || session.Host != route.Host {
		h.notShown(w, route, false)
		return
	}
	live, err := p.gitlab.Project(ctx, route.Host, session.Token, route.Path)
	if err == nil {
		err = p.gitlab.Pipelines(ctx, route.Host, session.Token, live.ID)
	}
	if err != nil {
		h.readFailure(w, route, err, false)
		return
	}
	// Someone who later takes the name has another project ID.
	if !found || !strings.HasSuffix(project.Tenant, ":"+strconv.FormatInt(live.ID, 10)) {
		h.notShown(w, route, true)
		return
	}
	h.renderProject(w, r, route, project, nil)
}

// sourceView checks the reader against the source repository, which is where
// CircleCI and Buildkite readers sign in.
func (h *Handler) sourceView(w http.ResponseWriter, r *http.Request, route projectRoute) {
	p, ctx := h.providers, r.Context()
	project, err := p.store.Project(ctx, route.tenant())
	if err != nil && !errors.Is(err, ErrNotFound) {
		fail(w, 503)
		return
	}
	admitted, listed := h.admits(project.Tenant)
	found := err == nil && admitted
	if found && project.Mode == "public" {
		if !h.permitView(listed) || !h.permit("project:"+project.Tenant, 200) {
			fail(w, 429)
			return
		}
		public := false
		if p.Public != nil {
			if public, err = p.Public(ctx, project.Source, ""); err != nil {
				fail(w, 503)
				return
			}
		}
		if public {
			h.renderProject(w, r, route, project, nil)
			return
		}
		if p.store.WithdrawProject(ctx, project) != nil {
			fail(w, 503)
			return
		}
	}
	found = found && project.Mode == "private"
	// The token is checked before anything stored can change the answer.
	session, err := h.Sessions.read(r, "session")
	if err == nil {
		err = h.checkReader(ctx, session)
		if errors.Is(err, errGitHubTransient) || errors.Is(err, errGitHubQuota) {
			fail(w, 503)
			return
		}
		if errors.Is(err, errUnauthorized) {
			clearSession(w)
		}
	}
	if err != nil {
		h.notShown(w, route, false)
		return
	}
	if !found {
		h.notShown(w, route, true)
		return
	}
	host, path, _ := strings.Cut(project.Source, "/")
	// source is the host's own ID of the repository the reader can read.
	var source string
	var created time.Time
	switch {
	case host == "github.com" && session.Provider == "" && h.sources != nil:
		var id int64
		id, err = h.sources.ReaderRepository(ctx, path, session.Token)
		source = strconv.FormatInt(id, 10)
	case session.Provider == string(ciauth.GitLab) && session.Host == host && p.GitLab[host] != "":
		var live gitlabProject
		live, err = p.gitlab.Project(ctx, host, session.Token, path)
		if err == nil {
			source, created, err = strconv.FormatInt(live.ID, 10), live.CreatedAt, p.gitlab.Branches(ctx, host, session.Token, live.ID)
		}
	case session.Provider == string(ciauth.Bitbucket) && host == "bitbucket.org" && p.BitbucketClientID != "":
		var live bitbucketRepository
		live, err = p.bitbucket.Repository(ctx, session.Token, path)
		source, created = live.UUID, live.CreatedAt
	default:
		h.notShown(w, route, true)
		return
	}
	if err != nil {
		h.readFailure(w, route, err, true)
		return
	}
	matched := project.SourceID == source
	if project.SourceID == "" && host != "github.com" {
		matched, err = p.store.PinSourceID(ctx, project.Tenant, source, created)
		if err != nil {
			fail(w, 503)
			return
		}
	}
	if !matched {
		h.notShown(w, route, true)
		return
	}
	h.renderProject(w, r, route, project, nil)
}

// checkReader asks a session's provider whether its token still holds.
func (h *Handler) checkReader(ctx context.Context, session sessionData) error {
	var err error
	switch {
	case session.Provider == "":
		_, err = h.GitHub.User(ctx, session.Token)
	case session.Provider == string(ciauth.GitLab) && h.providers.GitLab[session.Host] != "":
		_, err = h.providers.gitlab.User(ctx, session.Host, session.Token)
	case session.Provider == string(ciauth.Bitbucket) && h.providers.BitbucketClientID != "":
		err = h.providers.bitbucket.Check(ctx, session.Token)
	default:
		err = errDenied
	}
	return err
}

func (h *Handler) readFailure(w http.ResponseWriter, route projectRoute, err error, signed bool) {
	switch {
	case errors.Is(err, errGitHubTransient) || errors.Is(err, errGitHubQuota):
		fail(w, 503)
	case errors.Is(err, errUnauthorized):
		clearSession(w)
		h.notShown(w, route, signed)
	default:
		h.notShown(w, route, true)
	}
}

// notShown answers for a report that is missing and for one the reader may not
// see. It is built from the URL alone, so it cannot tell them apart.
func (h *Handler) notShown(w http.ResponseWriter, route projectRoute, signed bool) {
	if route.JSON {
		if signed {
			fail(w, 404)
		} else {
			fail(w, 401)
		}
		return
	}
	query := "return=" + url.QueryEscape(route.path())
	gitlab := func(host string) reportentry.SignInLink {
		return reportentry.SignInLink{Label: "Sign in with GitLab on " + host, URL: "/auth/gitlab/login?host=" + url.QueryEscape(host) + "&" + query}
	}
	var links []reportentry.SignInLink
	bitbucket := reportentry.SignInLink{Label: "Sign in with Bitbucket", URL: "/auth/bitbucket/login?" + query}
	switch route.Provider {
	case ciauth.GitLab:
		links = append(links, gitlab(route.Host))
	case ciauth.Bitbucket:
		if h.providers.BitbucketClientID != "" {
			links = append(links, bitbucket)
		}
	default:
		links = append(links, reportentry.SignInLink{Label: "Sign in with GitHub", URL: "/auth/login?" + query})
		for _, host := range slices.Sorted(maps.Keys(h.providers.GitLab)) {
			links = append(links, gitlab(host))
		}
		if h.providers.BitbucketClientID != "" {
			links = append(links, bitbucket)
		}
	}
	reportentry.ServeSignIn(w, links)
}

type projectRun struct {
	Run       string    `json:"run"`
	SHA       string    `json:"sha"`
	Reported  bool      `json:"sha_reported"`
	Ref       string    `json:"ref"`
	UpdatedAt int64     `json:"updated_at"`
	Jobs      int       `json:"jobs"`
	Totals    JobTotals `json:"totals"`
}

// projectHistory sums job rows, newest first, into runs. Each job's row
// holds its cumulative totals, so republishing never counts twice.
func projectHistory(rows []JobRecord, more bool) ([]projectRun, bool) {
	runs := []projectRun{}
	at := map[string]int{}
	jobs := map[[2]string]bool{}
	for _, row := range rows {
		i, ok := at[row.Run]
		if !ok {
			i = len(runs)
			at[row.Run] = i
			runs = append(runs, projectRun{Run: row.Run, SHA: row.SHA, Reported: row.Reported, Ref: row.Ref, UpdatedAt: row.UpdatedAt})
		}
		runs[i].Totals.add(row.Totals)
		if job := [2]string{row.Run, row.Job}; !jobs[job] {
			jobs[job] = true
			runs[i].Jobs++
		}
	}
	// The oldest run may have rows beyond the cut.
	if more && len(runs) > 1 {
		runs = runs[:len(runs)-1]
	}
	if len(runs) > projectRuns {
		runs, more = runs[:projectRuns], true
	}
	return runs, more
}

func (h *Handler) renderProject(w http.ResponseWriter, r *http.Request, route projectRoute, project Project, public *publicGitLabReport) {
	// Public views already spent their allowance before the visibility check.
	if project.Mode == "private" && !h.permitView(h.providers.Projects[project.Tenant]) {
		fail(w, 429)
		return
	}
	data, err := h.projectData(r, route, project, public)
	switch {
	case errors.Is(err, ErrNotFound):
		h.notShown(w, route, true)
	case errors.Is(err, errReportQuery):
		fail(w, 400)
	case errors.Is(err, ErrHistoryChanged):
		fail(w, 409)
	case errors.Is(err, errBusy):
		fail(w, 429)
	case err != nil:
		fail(w, 503)
	case route.JSON:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(data)
	case Dashboard(w, data) != nil:
		fail(w, 500)
	}
}

func (h *Handler) legacyProject(ctx context.Context, project Project) (any, error) {
	rows, more, err := h.jobs(ctx, project, true)
	if err != nil {
		return nil, err
	}
	runs, more := projectHistory(rows, more)
	return struct {
		Schema    string       `json:"schema"`
		Source    string       `json:"source"`
		Mode      string       `json:"mode"`
		Runs      []projectRun `json:"runs"`
		Truncated bool         `json:"truncated"`
	}{"stoop.project.history/1", project.Source, project.Mode, runs, more}, nil
}

// startLogin records a single-use login state bound to its provider and host,
// and returns the PKCE challenge.
func (h *Handler) startLogin(w http.ResponseWriter, r *http.Request, state sessionData) (nonce, challenge string, ok bool) {
	nonce, err := randomValue(32)
	if err == nil {
		state.Verifier, err = randomValue(32)
	}
	if err != nil {
		fail(w, 503)
		return "", "", false
	}
	state.Kind, state.Nonce, state.Expiry = "state", nonce, time.Now().Add(10*time.Minute).Unix()
	if h.Store.RememberLogin(r.Context(), nonce, time.Unix(state.Expiry, 0)) != nil || h.Sessions.set(w, state) != nil {
		fail(w, 503)
		return "", "", false
	}
	sum := sha256.Sum256([]byte(state.Verifier))
	return nonce, base64.RawURLEncoding.EncodeToString(sum[:]), true
}

func (h *Handler) gitlabLogin(w http.ResponseWriter, r *http.Request) {
	host, path := r.URL.Query().Get("host"), r.URL.Query().Get("return")
	client := h.providers.GitLab[host]
	if client == "" || !gitlabReturn(host, path) {
		fail(w, 400)
		return
	}
	nonce, challenge, ok := h.startLogin(w, r, sessionData{Provider: string(ciauth.GitLab), Host: host, Return: path})
	if !ok {
		return
	}
	q := url.Values{"client_id": {client}, "redirect_uri": {reportsOrigin + gitlabCallback(host)}, "response_type": {"code"}, "scope": {"read_api"}, "state": {nonce}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	http.Redirect(w, r, "https://"+host+"/oauth/authorize?"+q.Encode(), http.StatusFound)
}

// gitlabReturn accepts that instance's report pages and those of CircleCI and
// Buildkite projects, whose source may be there.
func gitlabReturn(host, path string) bool {
	route, ok := parseProject(path)
	return ok && !route.JSON && route.Provider != ciauth.Bitbucket && (route.Provider != ciauth.GitLab || route.Host == host)
}

// githubReturn accepts repository reports and, when their providers are on,
// those of CircleCI and Buildkite projects.
func (h *Handler) githubReturn(path string) bool {
	if validReturn(path) {
		return true
	}
	route, ok := parseProject(path)
	return ok && !route.JSON && (route.Provider == ciauth.CircleCI || route.Provider == ciauth.Buildkite) && h.providers != nil && h.providers.serves(route)
}

func (h *Handler) gitlabFinish(w http.ResponseWriter, r *http.Request) {
	state, code, ok := h.takeState(w, r, string(ciauth.GitLab))
	if !ok {
		return
	}
	p, ctx := h.providers, r.Context()
	client := p.GitLab[state.Host]
	// Only the instance that began the sign-in may receive its code.
	if client == "" || r.URL.Path != gitlabCallback(state.Host) || state.Device == "" && !gitlabReturn(state.Host, state.Return) {
		fail(w, 400)
		return
	}
	if state.Device != "" {
		h.deviceSigned(w, r, state, code)
		return
	}
	token, expiry, err := p.gitlab.Exchange(ctx, state.Host, client, code, state.Verifier)
	if err != nil || token == "" || !expiry.After(time.Now()) {
		fail(w, 403)
		return
	}
	user, err := p.gitlab.User(ctx, state.Host, token)
	if err != nil {
		fail(w, 403)
		return
	}
	if h.Sessions.set(w, sessionData{Kind: "session", Provider: state.Provider, Host: state.Host, Subject: strconv.FormatInt(user, 10), Token: token, Expiry: expiry.Unix()}) != nil {
		fail(w, 503)
		return
	}
	http.Redirect(w, r, state.Return, http.StatusFound)
}

// takeState consumes the login state of one provider's callback.
func (h *Handler) takeState(w http.ResponseWriter, r *http.Request, provider string) (sessionData, string, bool) {
	s, err := h.Sessions.read(r, "state")
	clearSession(w)
	code := r.URL.Query().Get("code")
	if err != nil || s.Provider != provider || r.URL.Query().Get("state") != s.Nonce || code == "" {
		fail(w, 400)
		return s, "", false
	}
	consumed, err := h.Store.ConsumeLogin(r.Context(), s.Nonce)
	if err != nil {
		fail(w, 503)
		return s, "", false
	}
	if !consumed {
		fail(w, 400)
		return s, "", false
	}
	return s, code, true
}
