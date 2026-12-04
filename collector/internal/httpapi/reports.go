package httpapi

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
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
	Store                    store.Store
	Key                      []byte
	ReadsAccepted            bool
	ReportsAccepted          bool
	DeveloperReportsAccepted bool
	AuthRoutesAccepted       bool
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
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	changed, err := h.Ingest.Accept(ctx, report)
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
