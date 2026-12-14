package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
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
}

type repoWindow struct {
	start time.Time
	count int
}
type Admission struct {
	RepositoryID string
	OwnerID      string
}

type ReportPolicy struct {
	Admissions []Admission
}

// ParseAdmissions requires one to four unique repository/owner pairs.
func ParseAdmissions(value string) ([]Admission, error) {
	pairs := strings.Split(value, ",")
	if len(pairs) < 1 || len(pairs) > 4 {
		return nil, errors.New("invalid report admissions")
	}
	admissions := make([]Admission, 0, len(pairs))
	seen := make(map[string]struct{}, len(pairs))
	for _, pair := range pairs {
		repo, owner, ok := strings.Cut(pair, ":")
		if !ok {
			return nil, errors.New("invalid report admissions")
		}
		if _, err := identity.RepositoryIDProject(repo); err != nil {
			return nil, errors.New("invalid report admissions")
		}
		if _, err := identity.RepositoryIDProject(owner); err != nil {
			return nil, errors.New("invalid report admissions")
		}
		if _, ok := seen[repo]; ok {
			return nil, errors.New("invalid report admissions")
		}
		seen[repo] = struct{}{}
		admissions = append(admissions, Admission{RepositoryID: repo, OwnerID: owner})
	}
	return admissions, nil
}

var pullMergeRef = regexp.MustCompile(`^refs/pull/[1-9][0-9]*/merge$`)

func (p *ReportPolicy) allows(subject oidc.Identity) (bool, bool) {
	if p == nil || len(p.Admissions) == 0 {
		return false, false
	}
	index := -1
	for i, admission := range p.Admissions {
		if admission.RepositoryID == subject.RepositoryID && admission.OwnerID == subject.OwnerID {
			index = i
			break
		}
	}
	if index < 0 {
		return false, false
	}
	if _, err := identity.RepositoryProject(subject.Repository); err != nil {
		return false, false
	}
	prefix := subject.Repository + "/.github/workflows/"
	if index > 0 {
		workflow := prefix + "stoop-report.yml@refs/heads/main"
		return subject.EventName == "workflow_run" && subject.Ref == "refs/heads/main" &&
			subject.WorkflowRef == workflow && (subject.JobWorkflowRef == "" || subject.JobWorkflowRef == workflow), true
	}
	validRef := (subject.EventName == "push" && subject.Ref == "refs/heads/main") ||
		(subject.EventName == "pull_request" && pullMergeRef.MatchString(subject.Ref)) ||
		(subject.EventName == "merge_group" && strings.HasPrefix(subject.Ref, "refs/heads/gh-readonly-queue/main/") && len(subject.Ref) > len("refs/heads/gh-readonly-queue/main/"))
	if !validRef {
		return false, false
	}
	ci := prefix + "ci.yml@" + subject.Ref
	collector := prefix + "collector.yml@" + subject.Ref
	proof := prefix + "collector-deploy.yml@refs/heads/main"
	same := subject.JobWorkflowRef == "" || subject.JobWorkflowRef == subject.WorkflowRef
	return (subject.WorkflowRef == ci && same) ||
		(subject.WorkflowRef == collector && (same || (subject.EventName == "push" && subject.Ref == "refs/heads/main" && subject.JobWorkflowRef == proof))), false
}

func (h *Handler) reportRepositoryLimit(id string) bool {
	h.repoMu.Lock()
	defer h.repoMu.Unlock()
	now := time.Now()
	if h.repoLimits == nil {
		h.repoLimits = make(map[string]repoWindow)
	}
	window, ok := h.repoLimits[id]
	if !ok && len(h.repoLimits) >= 10000 {
		for key, value := range h.repoLimits {
			if now.Sub(value.start) >= time.Minute {
				delete(h.repoLimits, key)
			}
		}
		if len(h.repoLimits) >= 10000 {
			return false
		}
	}
	if !ok || now.Sub(window.start) >= time.Minute {
		window = repoWindow{start: now}
	}
	if window.count >= 150 {
		return false
	}
	window.count++
	h.repoLimits[id] = window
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
		if r.URL.Path == "/v1/totals" || strings.HasPrefix(r.URL.Path, "/b/") {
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
	bodyProject, nameErr := identity.RepositoryProject(subject.Repository)
	_, ownerErr := identity.RepositoryIDProject(subject.OwnerID)
	_, jobErr := identity.RepositoryIDProject(subject.CheckRunID)
	if projectErr != nil || nameErr != nil || ownerErr != nil || jobErr != nil {
		h.Logs.Inc(logx.Unauthenticated)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	admitted, delegated := h.ReportPolicy.allows(subject)
	if !admitted {
		h.Logs.Inc(logx.Refused)
		w.WriteHeader(http.StatusGone)
		return
	}
	sourceHeaders := r.Header.Values("X-Stoop-Source-Check-Run-Id")
	jobCheckRunID := subject.CheckRunID
	if delegated {
		if len(sourceHeaders) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := identity.RepositoryIDProject(sourceHeaders[0]); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		jobCheckRunID = sourceHeaders[0]
	} else if len(sourceHeaders) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !h.reportRepositoryLimit(subject.RepositoryID) {
		h.Logs.Inc(logx.Limited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if !h.Limits.Report() {
		h.Logs.Inc(logx.Limited)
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
	changed, err := h.Ingest.Accept(ctx, report, project)
	switch {
	case errors.Is(err, ingest.ErrCap):
		h.Logs.Inc(logx.Limited)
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
