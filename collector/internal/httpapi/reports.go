package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type Handler struct {
	Reads                    *totals.Service
	Ingest                   *ingest.Service
	Limits                   *limits.Limiter
	Logs                     *logx.Counters
	ClaimVerifier            TokenVerifier
	DeleteVerifier           TokenVerifier
	ReportVerifier           TokenVerifier
	ReportPolicy             *ReportPolicy
	Store                    store.Store
	Key                      []byte
	ReadsAccepted            bool
	BadgeReadsAccepted       bool
	ReportsAccepted          bool
	DeveloperReportsAccepted bool
	AuthRoutesAccepted       bool
	ClaimRouteAccepted       bool
	repoMu                   sync.Mutex
	repoLimits               map[string]repoWindow
	ownerLimits              map[string]repoWindow
}

type repoWindow struct {
	start time.Time
	count int
}
type ReportPolicy struct {
	deniedRepos  map[string]struct{}
	deniedOwners map[string]struct{}
}

// ParseDenied accepts "none" or up to 200 unique repo and owner identifiers.
func ParseDenied(value string) (*ReportPolicy, error) {
	p := &ReportPolicy{deniedRepos: map[string]struct{}{}, deniedOwners: map[string]struct{}{}}
	if value == "none" {
		return p, nil
	}
	entries := strings.Split(value, ",")
	if len(entries) > 200 {
		return nil, errors.New("invalid report deny list")
	}
	for _, entry := range entries {
		kind, id, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, errors.New("invalid report deny list")
		}
		if len(id) == 0 || id[0] < '1' || id[0] > '9' {
			return nil, errors.New("invalid report deny list")
		}
		for _, digit := range id {
			if digit < '0' || digit > '9' {
				return nil, errors.New("invalid report deny list")
			}
		}
		var set map[string]struct{}
		switch kind {
		case "repo":
			set = p.deniedRepos
		case "owner":
			set = p.deniedOwners
		default:
			return nil, errors.New("invalid report deny list")
		}
		if _, exists := set[id]; exists {
			return nil, errors.New("invalid report deny list")
		}
		set[id] = struct{}{}
	}
	return p, nil
}

func (p *ReportPolicy) Admits(subject oidc.Identity) bool {
	if p == nil {
		return false
	}
	if _, denied := p.deniedRepos[subject.RepositoryID]; denied {
		return false
	}
	if _, denied := p.deniedOwners[subject.OwnerID]; denied {
		return false
	}
	_, err := identity.RepositoryProject(subject.Repository)
	return err == nil
}

func Delegates(subject oidc.Identity) bool {
	const prefix = "refs/heads/"
	return subject.EventName == "workflow_run" &&
		strings.HasPrefix(subject.Ref, prefix) && len(subject.Ref) > len(prefix) &&
		subject.WorkflowRef == subject.Repository+"/.github/workflows/stoop-report.yml@"+subject.Ref &&
		(subject.JobWorkflowRef == "" || subject.JobWorkflowRef == subject.WorkflowRef)
}

func (p *ReportPolicy) DeniedHandles(key []byte) ([]string, error) {
	handles := make([]string, 0, len(p.deniedRepos))
	for id := range p.deniedRepos {
		sum := sha256.Sum256([]byte("stoop metrics repository v1\ngithub.com/" + id))
		handle, err := identity.PKey(key, hex.EncodeToString(sum[:]))
		if err != nil {
			return nil, err
		}
		handles = append(handles, handle)
	}
	return handles, nil
}

func (h *Handler) reportLimit(id string, owner bool) bool {
	h.repoMu.Lock()
	defer h.repoMu.Unlock()
	now := time.Now()
	limits, max := &h.repoLimits, 150
	if owner {
		limits, max = &h.ownerLimits, 200
	}
	if *limits == nil {
		*limits = make(map[string]repoWindow)
	}
	window, ok := (*limits)[id]
	if !ok && len(*limits) >= 10000 {
		for key, value := range *limits {
			if now.Sub(value.start) >= time.Minute {
				delete(*limits, key)
			}
		}
		if len(*limits) >= 10000 {
			return false
		}
	}
	if !ok || now.Sub(window.start) >= time.Minute {
		window = repoWindow{start: now}
	}
	if window.count >= max {
		return false
	}
	window.count++
	(*limits)[id] = window
	return true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	defer func() {
		if recover() != nil {
			h.Logs.Inc(logx.Panicked)
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}()
	if r.URL.Path == "/v1/claim" || r.URL.Path == "/v1/delete" {
		if (r.URL.Path == "/v1/claim" && !h.ClaimRouteAccepted) || (r.URL.Path == "/v1/delete" && !h.AuthRoutesAccepted) {
			w.WriteHeader(http.StatusGone)
			return
		}
		h.authenticated(w, r)
		return
	}
	if r.URL.Path != "/v1/reports" {
		if r.URL.Path == "/v1/totals" || strings.HasPrefix(r.URL.Path, "/b/") || strings.HasPrefix(r.URL.Path, "/r/") {
			h.read(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !h.ReportsAccepted {
		w.WriteHeader(http.StatusGone)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		h.Logs.Inc(logx.Refused)
		w.WriteHeader(http.StatusGone)
		return
	}
	if len(values) != 1 || len(values[0]) < 8 || !strings.EqualFold(values[0][:6], "Bearer") || values[0][6] != ' ' || !validBearerToken(values[0][7:]) {
		h.Logs.Inc(logx.Unauthenticated)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if h.ReportVerifier == nil {
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	verifyCtx, verifyCancel := context.WithTimeout(r.Context(), time.Second)
	subject, err := h.ReportVerifier.Verify(verifyCtx, values[0][7:])
	verifyCancel()
	if errors.Is(err, oidc.ErrInvalid) {
		h.Logs.Inc(logx.Unauthenticated)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	project, projectErr := identity.RepositoryIDProject(subject.RepositoryID)
	_, ownerErr := identity.RepositoryIDProject(subject.OwnerID)
	_, jobErr := identity.RepositoryIDProject(subject.CheckRunID)
	if projectErr != nil || ownerErr != nil || jobErr != nil {
		h.Logs.Inc(logx.Unauthenticated)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !h.ReportPolicy.Admits(subject) {
		h.Logs.Inc(logx.Refused)
		w.WriteHeader(http.StatusGone)
		return
	}
	bodyProject, _ := identity.RepositoryProject(subject.Repository)
	sourceHeaders := r.Header.Values("X-Stoop-Source-Check-Run-Id")
	jobCheckRunID := subject.CheckRunID
	delegated := len(sourceHeaders) > 0
	if delegated {
		if !Delegates(subject) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if len(sourceHeaders) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := identity.RepositoryIDProject(sourceHeaders[0]); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		jobCheckRunID = sourceHeaders[0]
	}
	if !h.reportLimit(subject.RepositoryID, false) || !h.reportLimit(subject.OwnerID, true) || !h.Limits.Report() {
		h.Logs.Inc(logx.Limited)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Content-Encoding") {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
	}
	if r.ContentLength > schema.MaxBytes {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if r.Body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, schema.MaxBytes+1))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(body) > schema.MaxBytes {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	report, err := schema.Decode(body)
	if err != nil {
		h.Logs.Inc(logx.Invalid)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if delegated && report.Source != schema.GitHubActions {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if report.Source == schema.Developer && !h.DeveloperReportsAccepted {
		w.WriteHeader(http.StatusGone)
		return
	}
	if report.Project != bodyProject {
		h.Logs.Inc(logx.Invalid)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	jobID := sha256.Sum256([]byte("stoop metrics job v1\n" + subject.RepositoryID + "\n" + jobCheckRunID))
	report.Report = hex.EncodeToString(jobID[:16])
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	changed, err := h.Ingest.Accept(ctx, report, project, subject.OwnerID)
	switch {
	case errors.Is(err, ingest.ErrCap):
		h.Logs.Inc(logx.Limited)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	case err != nil:
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		if !changed && report.Source == schema.Developer {
			h.Logs.Inc(logx.IgnoredDeveloper)
		} else if !changed {
			h.Logs.Inc(logx.IgnoredCI)
		} else if report.Source == schema.Developer {
			h.Logs.Inc(logx.AcceptedDeveloper)
		} else {
			h.Logs.Inc(logx.AcceptedCI)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
