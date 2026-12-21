package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	mu                             sync.Mutex
	limits                         map[string]window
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
	return &Handler{Store: store, Verifier: v, GitHub: github, Sessions: s, ClientID: clientID, Owners: owners, Repositories: repositories, PublishAccepted: publish, ViewsAccepted: views}, nil
}

// Check the identity before reading a publish body, then check its mode.
type reportAccess struct{ admitted, allowPublic bool }

func (h *Handler) access(ownerID, repoID, visibility string) reportAccess {
	// A pinned repository cannot fall back to owner-wide access after a transfer.
	if owner, pinned := h.Repositories[repoID]; pinned {
		return reportAccess{admitted: owner == ownerID && visibility == "private"}
	}
	_, listed := h.Owners[ownerID]
	return reportAccess{admitted: listed, allowPublic: listed && visibility == "public"}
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
	if !h.ViewsAccepted {
		fail(w, 410)
		return
	}
	switch r.URL.Path {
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
			route, ok := parseReport(r.URL.Path)
			if !ok {
				break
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
	reportentry.Serve(w, true)
}

func (h *Handler) permitPublicView(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.limits == nil {
		h.limits = map[string]window{}
	}
	now := time.Now()
	if len(h.limits) > 10000 {
		for k, v := range h.limits {
			if now.Sub(v.start) >= time.Minute {
				delete(h.limits, k)
			}
		}
		if len(h.limits) > 10000 {
			return false
		}
	}
	v := h.limits[id]
	if now.Sub(v.start) >= time.Minute {
		v = window{start: now}
	}
	v.count++
	h.limits[id] = v
	return v.count <= 200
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
	if err != nil {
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

func unauth(w http.ResponseWriter, r *http.Request, jsonRoute bool, path string) {
	if jsonRoute {
		fail(w, 401)
		return
	}
	w.Header().Set("Location", "/auth/login?return="+url.QueryEscape(path))
	w.WriteHeader(http.StatusFound)
}

func (h *Handler) missingHistory(w http.ResponseWriter, r *http.Request, jsonRoute bool, path string) {
	if _, err := h.Sessions.read(r, "session"); err == nil {
		fail(w, 404)
		return
	}
	unauth(w, r, jsonRoute, path)
}

func (h *Handler) githubFailure(w http.ResponseWriter, r *http.Request, private, jsonRoute bool, path string, err error) {
	if private && errors.Is(err, errUnauthorized) {
		clearSession(w)
		unauth(w, r, jsonRoute, path)
	} else if errors.Is(err, errGitHubTransient) || errors.Is(err, errGitHubQuota) {
		fail(w, 503)
	} else {
		fail(w, 404)
	}
}

// Only fetch labels for this page. GitHub's run list contains the latest
// attempt, so older attempts need their own bounded lookups.
func (h *Handler) historyLabels(ctx context.Context, repo, token string, records []RunRecord, recent map[string]githubRun, public bool) (map[string]labels, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	type result struct {
		run githubRun
		err error
	}
	results := make([]result, len(records))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, record := range records {
		key := fmt.Sprintf("%d/%d", record.Run.ID, record.Run.Attempt)
		if run, ok := recent[key]; ok && run.ID == record.Run.ID && run.Attempt == record.Run.Attempt && run.HeadSHA == record.Run.HeadSHA {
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
			if public && errors.Is(result.err, errGitHubTransient) {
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

func (h *Handler) view(w http.ResponseWriter, r *http.Request, route reportRoute) {
	name := route.Owner + "/" + route.Repo
	base := reportPath(route.Owner, route.Repo, route.Run, route.Attempt)
	id, attempt, isJSON := route.Run, route.Attempt, route.JSON
	repo, err := h.Store.Lookup(r.Context(), name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			h.missingHistory(w, r, isJSON, base)
		} else {
			fail(w, 503)
		}
		return
	}
	if !h.access(repo.OwnerID, repo.ID, repo.Visibility).allows(repo.Mode) {
		h.missingHistory(w, r, isJSON, base)
		return
	}
	var userSession sessionData
	if repo.Mode == "private" {
		userSession, err = h.Sessions.read(r, "session")
		if err != nil {
			unauth(w, r, isJSON, base)
			return
		}
	}
	if !validRepo(repo) {
		fail(w, 404)
		return
	}
	// Anonymous views spend the installation's GitHub API budget. Private
	// views require a signed session and use the reader's own token.
	if repo.Mode == "public" && !h.permitPublicView(repo.ID) {
		fail(w, 429)
		return
	}
	it, live, err := h.GitHub.Installation(r.Context(), name, repo.ID)
	if err != nil {
		if errors.Is(err, errGitHubNotFound) && h.Store.Withdraw(r.Context(), repo) != nil {
			fail(w, 503)
			return
		}
		fail(w, 404)
		return
	}
	inst, token, _ := strings.Cut(it, ":")
	if inst != repo.InstallationID || strconv.FormatInt(live.ID, 10) != repo.ID || strconv.FormatInt(live.Owner.ID, 10) != repo.OwnerID {
		fail(w, 404)
		return
	}
	if repo.Mode == "public" && live.Visibility != "public" {
		if h.Store.Withdraw(r.Context(), repo) != nil {
			fail(w, 503)
			return
		}
		fail(w, 404)
		return
	}
	if live.Visibility != repo.Visibility {
		fail(w, 404)
		return
	}
	if repo.Mode == "private" {
		uid, e := h.GitHub.User(r.Context(), userSession.Token)
		if e != nil {
			h.githubFailure(w, r, true, isJSON, base, e)
			return
		}
		if uid != userSession.UserID {
			fail(w, 404)
			return
		}
		token = userSession.Token
	}
	var records []RunRecord
	var next string
	var labelMap map[string]labels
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
				h.githubFailure(w, r, repo.Mode == "private", isJSON, base, e)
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
		recent, e := h.GitHub.History(r.Context(), name, token)
		enrich := true
		if e != nil {
			if repo.Mode != "public" || !errors.Is(e, errGitHubTransient) {
				h.githubFailure(w, r, repo.Mode == "private", isJSON, base, e)
				return
			}
			enrich = false
		}
		before := r.URL.Query().Get("before")
		if len(before) > 1024 {
			fail(w, 400)
			return
		}
		records, next, e = h.Store.List(r.Context(), repo, before, 20)
		if e != nil {
			if errors.Is(e, ErrInvalidCursor) {
				fail(w, 400)
			} else if errors.Is(e, ErrNotFound) {
				fail(w, 404)
			} else {
				fail(w, 503)
			}
			return
		}
		if enrich {
			labelMap, e = h.historyLabels(r.Context(), name, token, records, recent, repo.Mode == "public")
			if e != nil {
				h.githubFailure(w, r, repo.Mode == "private", isJSON, base, e)
				return
			}
		}
	}
	data := historyData{Schema: "stoop.hosted.history/1", Repo: name, Mode: repo.Mode, Rows: make([]historyRow, 0, len(records))}
	if next != "" {
		data.Next = &next
	}
	for _, rec := range records {
		if rec.Mode != repo.Mode {
			fail(w, 404)
			return
		}
		l := labelMap[fmt.Sprintf("%d/%d", rec.Run.ID, rec.Run.Attempt)]
		data.Rows = append(data.Rows, historyRow{RunRecord: rec, Branch: l.Branch, Workflow: l.Workflow})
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
	if !validReturn(path) {
		fail(w, 400)
		return
	}
	nonce, e := randomValue(32)
	if e != nil {
		fail(w, 503)
		return
	}
	verifier, e := randomValue(32)
	if e != nil {
		fail(w, 503)
		return
	}
	exp := time.Now().Add(10 * time.Minute).Unix()
	if h.Store.RememberLogin(r.Context(), nonce, time.Unix(exp, 0)) != nil {
		fail(w, 503)
		return
	}
	if h.Sessions.set(w, sessionData{Kind: "state", Nonce: nonce, Verifier: verifier, Return: path, Expiry: exp}) != nil {
		fail(w, 503)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {h.ClientID}, "redirect_uri": {"https://reports.stoop.build/auth/callback"}, "state": {nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	http.Redirect(w, r, "https://github.com/login/oauth/authorize?"+q.Encode(), http.StatusFound)
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	s, err := h.Sessions.read(r, "state")
	clearSession(w)
	if err != nil || !validReturn(s.Return) || r.URL.Query().Get("state") != s.Nonce || r.URL.Query().Get("code") == "" {
		fail(w, 400)
		return
	}
	consumed, err := h.Store.ConsumeLogin(r.Context(), s.Nonce)
	if err != nil {
		fail(w, 503)
		return
	}
	if !consumed {
		fail(w, 400)
		return
	}
	token, expiry, err := h.GitHub.Exchange(r.Context(), r.URL.Query().Get("code"), s.Verifier)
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
