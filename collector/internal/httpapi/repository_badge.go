package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type ServiceTokenVerifier interface {
	Verify(context.Context, string) error
}

func (h *Handler) repositoryBadge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !h.BadgeReadsAccepted {
		w.WriteHeader(http.StatusGone)
		return
	}
	values := r.Header.Values("X-Stoop-Service-Token")
	if len(values) != 1 || !validBearerToken(values[0]) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if h.BadgeServiceVerifier == nil || h.Limits == nil || h.Reads == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	if !h.Limits.ServiceAuth(ctx) {
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			h.Logs.Inc(logx.Limited)
			w.WriteHeader(http.StatusTooManyRequests)
		}
		return
	}
	err := func() error {
		defer h.Limits.FinishServiceAuth()
		return h.BadgeServiceVerifier.Verify(ctx, values[0])
	}()
	if err != nil {
		if errors.Is(err, oidc.ErrInvalid) {
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	if !h.Limits.ServiceBadge() {
		h.Logs.Inc(logx.Limited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	if err != nil || len(body) > 1024 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') || !dec.More() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	name, err := dec.Token()
	var repositoryID string
	if err != nil || name != "repository_id" || dec.Decode(&repositoryID) != nil || dec.More() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	project, err := identity.RepositoryIDProject(repositoryID)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pkey, err := identity.PKey(h.Key, project)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	h.claimSnapshot(ctx, w, pkey)
}
