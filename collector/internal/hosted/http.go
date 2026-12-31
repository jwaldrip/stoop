package hosted

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/httpapi"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/reportentry"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type verifier interface {
	Verify(context.Context, string) (oidc.Identity, error)
}
type Handler struct {
	PublishAccepted, ViewsAccepted bool
	Store                          Store
	Verifier                       verifier
	GitHub                         githubAPI
	Sessions                       *sessions
	ClientID                       string
	Owners                         map[string]struct{}
	Repositories                   map[string]string // repository ID to owner ID
	Admission                      Admission
	metrics                        *metricsReader
	providers                      *providers // Nil unless a provider beyond GitHub is on.
	issuer                         *issuer    // Nil unless Stoop issues its own identity.
	sources                        githubSources
	mu                             sync.Mutex
	limits                         map[string]window
	full                           map[string]string // unlisted tenant to the date its allowance ran out
	rows                           map[string]heldRows
}
type window struct {
	start time.Time
	count int
}

func NewHandler(store Store, v *oidc.Verifier, github githubAPI, key []byte, clientID string, owners map[string]struct{}, repositories map[string]string, publish, views bool) (*Handler, error) {
	s, err := newSessions(key)
	if err != nil {
		return nil, err
	}
	h := &Handler{Store: store, Verifier: v, GitHub: github, Sessions: s, ClientID: clientID, Owners: owners, Repositories: repositories, PublishAccepted: publish, ViewsAccepted: views}
	h.sources, _ = github.(githubSources)
	return h, nil
}

// Check the identity before reading a publish body, then check its mode.
type reportAccess struct{ admitted, allowPublic, listed bool }

func (h *Handler) access(ownerID, repoID, visibility string) reportAccess {
	if h.denied(repoID) {
		return reportAccess{}
	}
	// A pinned repository cannot fall back to owner-wide access after a transfer,
	// or to open admission.
	if owner, pinned := h.Repositories[repoID]; pinned {
		ok := owner == ownerID && visibility == "private"
		return reportAccess{admitted: ok, listed: ok}
	}
	_, listed := h.Owners[ownerID]
	admitted := listed || h.Admission.Open
	return reportAccess{admitted: admitted, allowPublic: admitted && visibility == "public", listed: listed}
}

func (a reportAccess) allows(mode string) bool {
	return a.admitted && (mode == "private" || mode == "public" && a.allowPublic)
}

func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
}
func fail(w http.ResponseWriter, status int) { http.Error(w, http.StatusText(status), status) }
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	headers(w)
	if h.issuer != nil && h.serveIssuer(w, r) {
		return
	}
	if r.URL.Path == "/v1/runs" {
		if !h.PublishAccepted {
			fail(w, 410)
			return
		}
		if r.Method != "POST" {
			fail(w, 404)
			return
		}
		h.publish(w, r)
		return
	}
	if r.URL.Path == "/v1/jobs" {
		if !h.PublishAccepted || h.providers == nil {
			fail(w, 410)
			return
		}
		if r.Method != "POST" {
			fail(w, 404)
			return
		}
		h.publishJob(w, r)
		return
	}
	if !h.ViewsAccepted {
		fail(w, 410)
		return
	}
	if h.providers != nil {
		if route, ok := parseProject(r.URL.Path); ok && r.Method == http.MethodGet {
			h.projectView(w, r, route)
			return
		}
		switch r.URL.Path {
		case "/auth/gitlab/login":
			if r.Method == http.MethodGet {
				h.gitlabLogin(w, r)
				return
			}
		case "/auth/bitbucket/login":
			if r.Method == http.MethodGet && h.providers.BitbucketClientID != "" {
				h.bitbucketLogin(w, r)
				return
			}
		case bitbucketCallbackPath:
			if r.Method == http.MethodGet && h.providers.BitbucketClientID != "" {
				h.bitbucketFinish(w, r)
				return
			}
		}
		// Each instance returns to its own path under the callback.
		if r.Method == http.MethodGet && (r.URL.Path == gitlabCallbackPath || strings.HasPrefix(r.URL.Path, gitlabCallbackPath+"/")) {
			h.gitlabFinish(w, r)
			return
		}
	}
	switch r.URL.Path {
	case "/v1/totals":
		if r.Method == http.MethodGet {
			h.serveTotals(w, r)
			return
		}
	case "/":
		if r.Method == "GET" {
			h.entry(w, r)
			return
		}
	case "/auth/login":
		if r.Method == "GET" {
			h.login(w, r)
			return
		}
	case "/auth/callback":
		if r.Method == "GET" {
			h.callback(w, r)
			return
		}
	case "/auth/logout":
		if r.Method == "POST" {
			h.logout(w, r)
			return
		}
	default:
		if r.Method == "GET" {
			path, slash := strings.CutSuffix(r.URL.Path, "/")
			route, ok := parseReport(path)
			if !ok || slash && (route.Run != 0 || route.JSON) {
				break
			}
			if slash {
				route.Redirect = reportPath(route.Owner, route.Repo, 0, 0)
			}
			if route.Redirect != "" {
				target := route.Redirect
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				w.Header().Set("Location", target)
				w.WriteHeader(http.StatusPermanentRedirect)
				return
			}
			h.view(w, r, route)
			return
		}
	}
	fail(w, 404)
}

func (h *Handler) entry(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	if values, present := query["repo"]; present {
		if len(values) != 1 {
			fail(w, http.StatusBadRequest)
			return
		}
		owner, repo, ok := strings.Cut(values[0], "/")
		if !ok {
			fail(w, http.StatusBadRequest)
			return
		}
		if _, err := identity.RepositoryProject(values[0]); err != nil {
			fail(w, http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", reportPath(owner, repo, 0, 0))
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	var data *totals.Response
	if h.metrics != nil {
		data = h.metrics.publicTotals(r.Context())
	}
	reportentry.ServeTotals(w, data)
}

var errPublicViewBudget = errors.New("anonymous report request budget exhausted")

func (h *Handler) permitPublicView(id string) bool { return h.permit(id, 200) }

// permit allows limit requests a minute under one key.
func (h *Handler) permit(id string, limit int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return permitIn(&h.limits, id, limit)
}

// permitIn counts one request against limits, whose lock the caller holds. A
// full table refuses new keys only, so callers already counted stay served.
func permitIn(limits *map[string]window, id string, limit int) bool {
	if *limits == nil {
		*limits = map[string]window{}
	}
	now := time.Now()
	v, held := (*limits)[id]
	if !held && len(*limits) > 10000 {
		for k, v := range *limits {
			if now.Sub(v.start) >= time.Minute {
				delete(*limits, k)
			}
		}
		if len(*limits) > 10000 {
			return false
		}
	}
	if now.Sub(v.start) >= time.Minute {
		v = window{start: now}
	}
	v.count++
	(*limits)[id] = v
	return v.count <= limit
}

func (h *Handler) publish(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || len(auth) <= 7 {
		fail(w, 401)
		return
	}
	id, err := h.Verifier.Verify(r.Context(), strings.TrimPrefix(auth, "Bearer "))
	if err != nil {
		fail(w, 401)
		return
	}
	if !httpapi.Delegates(id) || !oneOf(id.Visibility, "public", "private", "internal") {
		fail(w, 403)
		return
	}
	access := h.access(id.OwnerID, id.RepositoryID, id.Visibility)
	if !access.admitted {
		fail(w, 403)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 262145))
	if err != nil || len(raw) > 262144 {
		fail(w, 400)
		return
	}
	rec, err := DecodeRun(raw)
	if err != nil || rec.Breakdown != nil && !rec.Breakdown.matchesVisibility(id.Visibility) {
		fail(w, 400)
		return
	}
	// Check the observation only at ingestion. A publisher can report an old
	// attempt, and the stored snapshot remains readable as the report ages.
	if b := rec.BadgeSnapshot; b != nil {
		now := time.Now()
		if b.AsOf < now.Add(-5*time.Minute).Unix() || b.AsOf > now.Add(time.Minute).Unix() {
			fail(w, 400)
			return
		}
	}
	if !access.allows(rec.Mode) {
		fail(w, 403)
		return
	}
	if ok, err := h.reserve(r.Context(), id.RepositoryID, access.listed, len(raw)); err != nil {
		fail(w, 503)
		return
	} else if !ok {
		refuseReport(w, 429, "quota")
		return
	}
	it, repo, err := h.GitHub.Installation(r.Context(), id.Repository, id.RepositoryID)
	if err != nil || strconv.FormatInt(repo.ID, 10) != id.RepositoryID || strconv.FormatInt(repo.Owner.ID, 10) != id.OwnerID || repo.Visibility != id.Visibility {
		fail(w, 403)
		return
	}
	inst, token, _ := strings.Cut(it, ":")
	if inst == "" || token == "" {
		fail(w, 403)
		return
	}
	wrapperID, e1 := strconv.ParseInt(id.RunID, 10, 64)
	wrapperAttempt, e2 := strconv.ParseInt(id.RunAttempt, 10, 64)
	if e1 != nil || e2 != nil || wrapperID <= 0 || wrapperAttempt <= 0 || repo.DefaultBranch == "" || id.Ref != "refs/heads/"+repo.DefaultBranch {
		fail(w, 403)
		return
	}
	wrapper, e := h.GitHub.Run(r.Context(), id.Repository, token, wrapperID, wrapperAttempt)
	if e != nil || wrapper.ID != wrapperID || wrapper.Attempt != wrapperAttempt || wrapper.Event != "workflow_run" || wrapper.Path != ".github/workflows/stoop-report.yml" || wrapper.Branch == nil || *wrapper.Branch != repo.DefaultBranch || wrapper.HeadSHA != id.SHA {
		fail(w, 403)
		return
	}
	run, err := h.GitHub.Run(r.Context(), id.Repository, token, rec.Run.ID, rec.Run.Attempt)
	if err != nil || run.ID != rec.Run.ID || run.Attempt != rec.Run.Attempt || run.HeadSHA != rec.Run.HeadSHA {
		fail(w, 422)
		return
	}
	if err = h.Store.Publish(r.Context(), id.Repository, Repository{ID: id.RepositoryID, OwnerID: id.OwnerID, InstallationID: inst, Mode: rec.Mode, Visibility: repo.Visibility}, rec); err != nil {
		fail(w, 503)
		return
	}
	// A listed repository's planner credit is read from its history.
	if !access.listed && h.Store.Count(r.Context(), runCounted(id.RepositoryID, &rec)) != nil {
		fail(w, 503)
		return
	}
	w.WriteHeader(204)
}

type historyRow struct {
	RunRecord
	Branch   *string `json:"branch"`
	Workflow *string `json:"workflow"`
}
type historyData struct {
	Schema string       `json:"schema"`
	Repo   string       `json:"repo"`
	Mode   string       `json:"mode"`
	Rows   []historyRow `json:"rows"`
	Next   *string      `json:"next"`
}

type reportView struct {
	Schema    string        `json:"schema"`
	Repo      string        `json:"repo"`
	Mode      string        `json:"mode"`
	Rows      []historyRow  `json:"rows"`
	Page      int           `json:"page"`
	Pages     int           `json:"pages"`
	Offset    *int          `json:"offset,omitempty"`
	Query     reportQuery   `json:"query"`
	Summary   reportSummary `json:"summary"`
	Unlabeled int           `json:"unlabeled"`
}

// A rerun shares its original branch and commit, but the workflow name
// belongs to the particular attempt GitHub returned.
type historyIdentity struct {
	id  int64
	sha string
}

func unauth(w http.ResponseWriter, r *http.Request, jsonRoute bool, path string) {
	if jsonRoute {
		fail(w, 401)
		return
	}
	w.Header().Set("Location", "/auth/login?return="+url.QueryEscape(path))
	w.WriteHeader(http.StatusFound)
}

func (h *Handler) missingHistory(w http.ResponseWriter, r *http.Request, signed, jsonRoute bool, path string) {
	if signed {
		fail(w, 404)
		return
	}
	unauth(w, r, jsonRoute, path)
}

// Setup is only a repository landing page. Attempt and JSON URLs retain their
// existing access and not-found behavior.
func serveRepositorySetup(w http.ResponseWriter, route reportRoute, authorized bool) bool {
	if route.JSON || route.Run != 0 {
		return false
	}
	login := ""
	if !authorized {
		login = "/auth/login?return=" + url.QueryEscape(reportPath(route.Owner, route.Repo, 0, 0))
	}
	reportentry.ServeSetup(w, reportentry.Setup{Repo: route.Owner + "/" + route.Repo, Login: login})
	return true
}

func (h *Handler) githubFailure(w http.ResponseWriter, r *http.Request, private bool, route reportRoute, path string, err error) {
	if errors.Is(err, errGitHubTransient) || errors.Is(err, errGitHubQuota) {
		fail(w, 503)
		return
	}
	if private && errors.Is(err, errUnauthorized) {
		clearSession(w)
		if !serveRepositorySetup(w, route, false) {
			unauth(w, r, route.JSON, path)
		}
		return
	}
	if errors.Is(err, errDenied) || errors.Is(err, errGitHubNotFound) || errors.Is(err, errUnauthorized) {
		if serveRepositorySetup(w, route, false) {
			return
		}
	} else if route.Run == 0 && !route.JSON {
		fail(w, 503)
		return
	}
	fail(w, 404)
}

// Only fetch labels for this page. GitHub's run list contains the latest
// attempt, so older attempts need their own bounded lookups.
func (h *Handler) historyLabels(ctx context.Context, repo, token string, records []RunRecord, recent map[historyIdentity]githubRun, public bool) (map[string]labels, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	type result struct {
		run githubRun
		err error
	}
	// One workflow lookup replaces several waves of per-attempt requests.
	// Use only this reader's token and this request's label map, after the
	// repository Actions check. It must not change aggregate groupings.
	const parallel = 4
	var missing int
	var workflow, through int64
	for i := range records {
		run := &records[i].Run
		if g, ok := recent[historyIdentity{run.ID, run.HeadSHA}]; ok && g.Attempt == run.Attempt {
			continue
		}
		if missing > 0 && workflow != run.WorkflowID {
			workflow = 0
			break
		}
		missing++
		workflow, through = run.WorkflowID, max(through, run.StartedAt)
	}
	if missing > parallel && workflow > 0 {
		runs, err := h.GitHub.WorkflowRuns(ctx, repo, token, workflow, through)
		if err != nil && !errors.Is(err, errGitHubNotFound) && !errors.Is(err, errGitHubTransient) {
			return nil, err
		}
		if err == nil {
			for _, run := range runs {
				key := historyIdentity{run.ID, run.HeadSHA}
				if _, found := recent[key]; !found && run.WorkflowID == workflow {
					recent[key] = run
				}
			}
		}
	}
	results := make([]result, len(records))
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallel)
	for i, record := range records {
		key := historyIdentity{record.Run.ID, record.Run.HeadSHA}
		if run, ok := recent[key]; ok && run.Attempt == record.Run.Attempt {
			results[i].run = run
			continue
		}
		wg.Add(1)
		go func(i int, record RunRecord) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i].err = errGitHubTransient
				return
			}
			results[i].run, results[i].err = h.GitHub.Run(ctx, repo, token, record.Run.ID, record.Run.Attempt)
		}(i, record)
	}
	wg.Wait()
	out := make(map[string]labels, len(records))
	for i, record := range records {
		result := results[i]
		if result.err != nil {
			// History already confirmed Actions access on this repository.
			// A retained attempt can outlive the corresponding GitHub run.
			if errors.Is(result.err, errGitHubNotFound) || public && errors.Is(result.err, errGitHubTransient) {
				continue
			}
			return nil, result.err
		}
		run := result.run
		if run.ID == record.Run.ID && run.Attempt == record.Run.Attempt && run.HeadSHA == record.Run.HeadSHA {
			out[fmt.Sprintf("%d/%d", run.ID, run.Attempt)] = labels{run.Branch, run.Name}
		}
	}
	return out, nil
}

// Only a text search needs older branch names. Walk GitHub's list until
// every possible additional match is accounted for or the list ends. An
// absent label counts as unknown, not a negative search result.
func (h *Handler) searchBranches(ctx context.Context, repoID, token string, view *reportView, records []RunRecord, known map[historyIdentity]githubRun, next string) error {
	search := newReportSearch(view.Query.Q)
	// Keep every retained identity, including direct matches, but only
	// continue paging for attempts whose inclusion depends on a branch.
	wanted := make(map[historyIdentity]int)
	pending := 0
	for i := range records {
		rec := &records[i]
		key := historyIdentity{rec.Run.ID, rec.Run.HeadSHA}
		needsBranch := view.Query.matchesFilters(rec) && !search.matches(&rec.Run, nil)
		if run, ok := known[key]; ok {
			if needsBranch && (run.Branch == nil || *run.Branch == "") {
				view.Unlabeled++
			}
			continue
		}
		count := wanted[key]
		if needsBranch {
			count++
			pending++
		}
		wanted[key] = count
	}
	seen := make(map[string]bool)
	for pending != 0 && next != "" {
		if seen[next] {
			return errGitHubTransient
		}
		seen[next] = true
		if view.Mode == "public" && !h.permitPublicView(repoID) {
			return errPublicViewBudget
		}
		page, err := h.GitHub.History(ctx, view.Repo, repoID, token, next)
		if err != nil {
			return err
		}
		for _, run := range page.Runs {
			key := historyIdentity{run.ID, run.HeadSHA}
			if count, ok := wanted[key]; ok {
				known[key] = run
				delete(wanted, key)
				pending -= count
				if run.Branch == nil || *run.Branch == "" {
					view.Unlabeled += count
				}
			}
		}
		next = page.Next
	}
	view.Unlabeled += pending
	return nil
}

func (h *Handler) reportPage(ctx context.Context, repo Repository, token, before string, view *reportView, known map[historyIdentity]githubRun, next string) ([]RunRecord, error) {
	generation, records, err := h.Store.Attempts(ctx, repo)
	if err != nil {
		return nil, err
	}
	for i := range records {
		if records[i].Mode != repo.Mode {
			return nil, ErrNotFound
		}
	}
	if before != "" {
		// An old HTML bookmark names a position, not a page number. Let
		// List validate the cursor and locate its first remaining attempt.
		anchor, _, err := h.Store.List(ctx, repo, before, 1)
		if err != nil {
			return nil, err
		}
		rank := 0
		for i := range records {
			if len(anchor) == 0 || reportChrono(&records[i].Run, &anchor[0].Run) > 0 {
				rank++
			}
		}
		view.Query.Page = 1 + rank/reportPageSize
		view.Offset = &rank
	}
	if view.Query.Q != "" {
		if err := h.searchBranches(ctx, repo.ID, token, view, records, known, next); err != nil {
			return nil, err
		}
	}
	// Page-specific lookups below must not change the aggregate splits
	// when paging through the same selection.
	live := make(map[string]labels, min(len(records), len(known)))
	for i := range records {
		run := &records[i].Run
		if g, ok := known[historyIdentity{run.ID, run.HeadSHA}]; ok {
			if g.Attempt == run.Attempt {
				live[reportLabelKey(run)] = labels{g.Branch, g.Name}
			} else if view.Query.Q != "" {
				live[reportLabelKey(run)] = labels{Branch: g.Branch}
			}
		}
	}
	var selected []RunRecord
	view.Summary, selected, view.Page, view.Pages = summarize(records, live, view.Query, time.Now())
	if view.Offset != nil {
		// Start exactly after the saved cursor. End at the normal page
		// boundary so the next numbered page neither skips nor repeats runs.
		start := *view.Offset - (view.Page-1)*reportPageSize
		selected = selected[start:]
	}
	return h.Store.Records(ctx, repo, generation, selected)
}

func (h *Handler) view(w http.ResponseWriter, r *http.Request, route reportRoute) {
	name := route.Owner + "/" + route.Repo
	base := reportPath(route.Owner, route.Repo, route.Run, route.Attempt)
	id, attempt, isJSON := route.Run, route.Attempt, route.JSON
	// GitHub answers for the reader's token before anything stored can change
	// a response, so a revoked session cannot tell which reports exist.
	userSession, err := h.Sessions.github(r)
	signed := err == nil
	var uid int64
	var readerErr error
	if signed {
		uid, readerErr = h.GitHub.User(r.Context(), userSession.Token)
		if errors.Is(readerErr, errUnauthorized) {
			clearSession(w)
			signed, readerErr = false, nil
		}
	}
	if !signed && !h.permit("signed-out-lookups", signedOutLookups) {
		fail(w, 429)
		return
	}
	// missing answers for a report that is not stored or not readable here.
	missing := func() {
		switch {
		case readerErr != nil:
			h.githubFailure(w, r, true, route, base, readerErr)
		case !serveRepositorySetup(w, route, false):
			h.missingHistory(w, r, signed, isJSON, base)
		}
	}
	repo, err := h.Store.Lookup(r.Context(), name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			missing()
		} else {
			fail(w, 503)
		}
		return
	}
	access := h.access(repo.OwnerID, repo.ID, repo.Visibility)
	if !access.allows(repo.Mode) {
		missing()
		return
	}
	if repo.Mode == "private" && (!signed || readerErr != nil) {
		if readerErr != nil {
			h.githubFailure(w, r, true, route, base, readerErr)
		} else if !serveRepositorySetup(w, route, false) {
			unauth(w, r, isJSON, base)
		}
		return
	}
	if !validRepo(repo) {
		if !serveRepositorySetup(w, route, false) {
			fail(w, 404)
		}
		return
	}
	// Anonymous views spend the installation's GitHub API budget. Private
	// views require a signed session and use the reader's own token.
	if !h.permitView(access.listed) || repo.Mode == "public" && !h.permitPublicView(repo.ID) {
		fail(w, 429)
		return
	}
	it, live, err := h.GitHub.Installation(r.Context(), name, repo.ID)
	if err != nil {
		if errors.Is(err, errGitHubNotFound) && h.Store.Withdraw(r.Context(), repo) != nil {
			fail(w, 503)
			return
		}
		if route.Run == 0 && !isJSON {
			if errors.Is(err, errGitHubNotFound) || errors.Is(err, errDenied) {
				serveRepositorySetup(w, route, false)
			} else {
				fail(w, 503)
			}
		} else {
			fail(w, 404)
		}
		return
	}
	inst, token, _ := strings.Cut(it, ":")
	if inst != repo.InstallationID || strconv.FormatInt(live.ID, 10) != repo.ID || strconv.FormatInt(live.Owner.ID, 10) != repo.OwnerID {
		if !serveRepositorySetup(w, route, false) {
			fail(w, 404)
		}
		return
	}
	if repo.Mode == "public" && live.Visibility != "public" {
		if h.Store.Withdraw(r.Context(), repo) != nil {
			fail(w, 503)
			return
		}
		if !serveRepositorySetup(w, route, false) {
			fail(w, 404)
		}
		return
	}
	if live.Visibility != repo.Visibility {
		if !serveRepositorySetup(w, route, false) {
			fail(w, 404)
		}
		return
	}
	if repo.Mode == "private" {
		if uid != userSession.UserID {
			if !serveRepositorySetup(w, route, false) {
				fail(w, 404)
			}
			return
		}
		token = userSession.Token
	}
	var records []RunRecord
	var next string
	var labelMap map[string]labels
	var report *reportView
	var badgeEligible bool
	if id != 0 {
		record, e := h.Store.Get(r.Context(), repo, id, attempt)
		if e != nil {
			if errors.Is(e, ErrNotFound) {
				fail(w, 404)
			} else {
				fail(w, 503)
			}
			return
		}
		run, e := h.GitHub.Run(r.Context(), name, token, id, attempt)
		if e == nil && repo.Mode == "private" {
			e = h.GitHub.Jobs(r.Context(), name, token, id, attempt)
		}
		records = []RunRecord{record}
		if e != nil {
			if repo.Mode != "public" || !errors.Is(e, errGitHubTransient) {
				h.githubFailure(w, r, repo.Mode == "private", route, base, e)
				return
			}
		} else {
			if run.ID != id || run.Attempt != attempt || run.HeadSHA != record.Run.HeadSHA {
				fail(w, 404)
				return
			}
			labelMap = map[string]labels{fmt.Sprintf("%d/%d", id, attempt): {run.Branch, run.Name}}
		}
	} else {
		// A signed session identifies the reader, but an Actions read
		// authorizes them. Do not reveal enrollment through query errors.
		first, e := h.GitHub.History(r.Context(), name, repo.ID, token, "")
		enrich := e == nil
		if !enrich && (repo.Mode != "public" || !errors.Is(e, errGitHubTransient)) {
			h.githubFailure(w, r, repo.Mode == "private", route, base, e)
			return
		}
		params, e := url.ParseQuery(r.URL.RawQuery)
		before := params.Get("before")
		if e != nil || len(before) > 1024 {
			fail(w, 400)
			return
		}
		if !isJSON || params.Has("view") {
			queryRequest := r
			if !isJSON && len(params) > 0 {
				// Shared links may include unrelated tracking parameters.
				// Keep the data API strict and validate recognized HTML filters.
				for key := range params {
					if !oneOf(key, "view", "before", "page", "source", "workflow", "gaps", "interrupted", "unpriced", "sort", "dir") {
						delete(params, key)
					}
				}
				if len(params) == 1 && len(params["before"]) == 1 && len(r.Header.Values("X-Stoop-Search")) == 0 {
					delete(params, "before")
				}
				queryRequest = &http.Request{URL: &url.URL{RawQuery: params.Encode()}, Header: r.Header}
			}
			query, err := parseReportQuery(queryRequest)
			if err != nil {
				fail(w, 400)
				return
			}
			if !isJSON {
				query.Overage = true
			} else {
				query.LegacyGaps = !params.Has("interrupted") && r.Header.Get("X-Stoop-Coverage") != "interruptions"
			}
			if !enrich && query.Q != "" {
				fail(w, 503)
				return
			}
			report = &reportView{Schema: "stoop.hosted.history/2", Repo: name, Mode: repo.Mode, Query: query}
		}
		recent := make(map[historyIdentity]githubRun, len(first.Runs))
		for _, run := range first.Runs {
			recent[historyIdentity{run.ID, run.HeadSHA}] = run
		}
		if report != nil {
			records, e = h.reportPage(r.Context(), repo, token, before, report, recent, first.Next)
		} else {
			records, next, e = h.Store.List(r.Context(), repo, before, reportPageSize)
		}
		if e != nil {
			switch {
			case errors.Is(e, ErrInvalidCursor):
				fail(w, 400)
			case errors.Is(e, ErrNotFound):
				if !serveRepositorySetup(w, route, false) {
					fail(w, 404)
				}
			case errors.Is(e, ErrHistoryChanged):
				fail(w, 409)
			case errors.Is(e, errPublicViewBudget):
				fail(w, 429)
			case errors.Is(e, errUnauthorized), errors.Is(e, errDenied), errors.Is(e, errGitHubNotFound):
				h.githubFailure(w, r, repo.Mode == "private", route, base, e)
			default:
				fail(w, 503)
			}
			return
		}
		if report != nil && report.Summary.Kept == 0 && serveRepositorySetup(w, route, true) {
			return
		}
		if enrich && len(records) != 0 {
			labelMap, e = h.historyLabels(r.Context(), name, token, records, recent, repo.Mode == "public")
			if e != nil {
				h.githubFailure(w, r, repo.Mode == "private", route, base, e)
				return
			}
		}
		badgeEligible = enrich
	}
	rows := make([]historyRow, len(records))
	for i, rec := range records {
		if rec.Mode != repo.Mode {
			if !serveRepositorySetup(w, route, false) {
				fail(w, 404)
			}
			return
		}
		if isJSON && report == nil {
			// Older clients validate the exact history/1 row shape.
			rec.Breakdown = nil
		}
		l := labelMap[reportLabelKey(&rec.Run)]
		rows[i] = historyRow{RunRecord: rec, Branch: l.Branch, Workflow: l.Workflow}
	}
	var data any
	if report != nil {
		report.Rows = rows
		if !isJSON && h.metrics != nil {
			live := false
			report.Summary.BadgeLive = &live
		}
		if !isJSON && h.metrics != nil && badgeEligible {
			result := h.metrics.repositoryBadge(r.Context(), repo.ID)
			if result.ok {
				live := true
				report.Summary.BadgeLive = &live
				report.Summary.BadgeSnapshot = result.snapshot
			}
		}
		data = *report
	} else {
		legacy := historyData{Schema: "stoop.hosted.history/1", Repo: name, Mode: repo.Mode, Rows: rows}
		if next != "" {
			legacy.Next = &next
		}
		data = legacy
	}
	if isJSON {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(data); err != nil {
			return
		}
		return
	}
	if Dashboard(w, data) != nil {
		fail(w, 500)
	}
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("return")
	if !h.githubReturn(path) {
		fail(w, 400)
		return
	}
	nonce, challenge, ok := h.startLogin(w, r, sessionData{Return: path})
	if !ok {
		return
	}
	q := url.Values{"client_id": {h.ClientID}, "redirect_uri": {"https://reports.stoop.build/auth/callback"}, "state": {nonce}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	http.Redirect(w, r, "https://github.com/login/oauth/authorize?"+q.Encode(), http.StatusFound)
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	s, code, ok := h.takeState(w, r, "")
	if !ok {
		return
	}
	if s.Device != "" {
		h.deviceSigned(w, r, s, code)
		return
	}
	if !h.githubReturn(s.Return) {
		fail(w, 400)
		return
	}
	token, expiry, err := h.GitHub.Exchange(r.Context(), code, s.Verifier)
	now := time.Now()
	if err != nil || token == "" || !expiry.After(now) {
		fail(w, 403)
		return
	}
	if expiry.After(now.Add(8 * time.Hour)) {
		expiry = now.Add(8 * time.Hour)
	}
	id, err := h.GitHub.User(r.Context(), token)
	if err != nil || id <= 0 {
		fail(w, 403)
		return
	}
	if h.Sessions.set(w, sessionData{Kind: "session", Token: token, UserID: id, Expiry: expiry.Unix()}) != nil {
		fail(w, 503)
		return
	}
	http.Redirect(w, r, s.Return, http.StatusFound)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "https://reports.stoop.build" {
		fail(w, 403)
		return
	}
	clearSession(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
