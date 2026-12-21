package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type TokenVerifier interface {
	Verify(context.Context, string) (oidc.Identity, error)
}

func validBearerToken(token string) bool {
	if len(token) == 0 || len(token) > 8192 {
		return false
	}
	segments, size := 1, 0
	for i := range len(token) {
		c := token[i]
		if c == '.' {
			if size == 0 || size%4 == 1 || segments == 3 {
				return false
			}
			segments++
			size = 0
			continue
		}
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
		size++
	}
	return segments == 3 && size > 0 && size%4 != 1
}

func (h *Handler) authenticated(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	value := values[0]
	if len(value) < 8 || !strings.EqualFold(value[:6], "Bearer") || value[6] != ' ' {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	token := strings.TrimLeft(value[7:], " ")
	if !validBearerToken(token) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	isDelete := r.URL.Path == "/v1/delete"
	verifier := h.ClaimVerifier
	if isDelete {
		verifier = h.DeleteVerifier
	}
	if verifier == nil || h.Store == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if !h.Limits.Auth(ctx) {
		if ctx.Err() != nil {
			h.Logs.Inc(logx.Unavailable)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		h.Logs.Inc(logx.Limited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	subject, err := func() (oidc.Identity, error) {
		verified := false
		defer func() { h.Limits.FinishAuth(verified) }()
		id, err := verifier.Verify(ctx, token)
		verified = err == nil
		return id, err
	}()
	if errors.Is(err, oidc.ErrInvalid) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !isDelete {
		if _, err := identity.RepositoryProject(subject.Repository); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := identity.RepositoryIDProject(subject.OwnerID); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := identity.RepositoryIDProject(subject.CheckRunID); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !h.ReportPolicy.Admits(subject) {
			w.WriteHeader(http.StatusGone)
			return
		}
	}
	if isDelete && !h.Limits.Delete() {
		h.Logs.Inc(logx.Limited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	project, err := identity.RepositoryIDProject(subject.RepositoryID)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	pkey, err := identity.PKey(h.Key, project)
	if err != nil {
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/claim" {
		if values := r.Header.Values("X-Stoop-Badge-Snapshot"); len(values) != 0 {
			// Never fall back to disclosing a handle on a malformed opt-in.
			if len(values) != 1 || values[0] != "1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			h.claimSnapshot(ctx, w, pkey)
			return
		}
		body, _ := json.Marshal(struct {
			Badge string `json:"badge"`
		}{pkey})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}
	deleted, complete, err := h.Store.DeleteProject(ctx, pkey, 10_000)
	if err != nil {
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, _ := json.Marshal(struct {
		Deleted  int64 `json:"deleted_jobs"`
		Complete bool  `json:"complete"`
	}{deleted, complete})
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *Handler) claimSnapshot(ctx context.Context, w http.ResponseWriter, id string) {
	if h.Reads == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, totals.MaxWait)
	defer cancel()
	snapshot, err := h.Reads.ClaimSnapshot(ctx, id, h.BadgeReadsAccepted)
	if err != nil {
		h.readError(w, err)
		return
	}
	if snapshot.Jobs == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body, _ := json.Marshal(struct {
		Snapshot totals.BadgeSnapshot `json:"badge_snapshot"`
	}{snapshot})
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
