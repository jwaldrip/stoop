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
	ReportRepositories       map[string]struct{}
	ReportPolicy             *ReportPolicy
	Store                    store.Store
	Key                      []byte
	ReadsAccepted            bool
	BadgeReadsAccepted       bool
	ReportsAccepted          bool
	DeveloperReportsAccepted bool
	AuthRoutesAccepted       bool
	repoMu                   sync.Mutex
	repoLimits               map[string]repoWindow
}

type repoWindow struct {
	start time.Time
	count int
}
type ReportPolicy struct {
	OwnerID, CIWorkflow, CollectorWorkflow, ProofWorkflow string
}

func (p *ReportPolicy) allows(subject oidc.Identity) bool {
	if subject.OwnerID != p.OwnerID || subject.EventName != "push" || subject.Ref != "refs/heads/main" {
		return false
	}
	// GitHub may omit job_workflow_ref or set it to the running workflow itself when no reusable
	// workflow is involved. Either way the job ran in the CI file; a different value means a
	// called reusable workflow, which is refused.
	return (subject.WorkflowRef == p.CIWorkflow && (subject.JobWorkflowRef == "" || subject.JobWorkflowRef == p.CIWorkflow)) ||
		(subject.WorkflowRef == p.CollectorWorkflow && subject.JobWorkflowRef == p.ProofWorkflow)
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
	if window.count >= 60 {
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
		if !h.AuthRoutesAccepted {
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
	if _, all := h.ReportRepositories["*"]; !all {
		if _, ok := h.ReportRepositories[subject.RepositoryID]; !ok {
			h.Logs.Inc(logx.Refused)
			w.WriteHeader(http.StatusGone)
			return
		}
	}
	if h.ReportPolicy != nil && !h.ReportPolicy.allows(subject) {
		h.Logs.Inc(logx.Refused)
		w.WriteHeader(http.StatusGone)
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
	if report.Source == schema.Developer && !h.DeveloperReportsAccepted {
		w.WriteHeader(http.StatusGone)
		return
	}
	if report.Project != bodyProject {
		h.Logs.Inc(logx.Invalid)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	jobID := sha256.Sum256([]byte("stoop metrics job v1\n" + subject.RepositoryID + "\n" + subject.CheckRunID))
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
