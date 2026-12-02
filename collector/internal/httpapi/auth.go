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
)

type TokenVerifier interface {
	Verify(context.Context, string) (string, error)
}

func (h *Handler) authenticated(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !h.Limits.Auth() {
		h.Logs.Inc(logx.Limited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) > 8192 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	verifier := h.ClaimVerifier
	if r.URL.Path == "/v1/delete" {
		verifier = h.DeleteVerifier
	}
	if verifier == nil || h.Store == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	repository, err := verifier.Verify(ctx, parts[1])
	if errors.Is(err, oidc.ErrInvalid) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		h.Logs.Inc(logx.Unavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	project, err := identity.RepositoryProject(repository)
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
