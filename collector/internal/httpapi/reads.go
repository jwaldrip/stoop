package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

func badgePath(path string) (string, string, bool) {
	if !strings.HasPrefix(path, "/b/") {
		return "", "", false
	}
	name := strings.TrimPrefix(path, "/b/")
	var ext string
	if strings.HasSuffix(name, ".svg") {
		ext = "svg"
		name = strings.TrimSuffix(name, ".svg")
	} else if strings.HasSuffix(name, ".json") {
		ext = "json"
		name = strings.TrimSuffix(name, ".json")
	} else {
		return "", "", false
	}
	if len(name) != 26 {
		return "", "", false
	}
	for _, c := range []byte(name) {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return "", "", false
		}
	}
	return name, ext, true
}

func (h *Handler) read(w http.ResponseWriter, r *http.Request) {
	id, ext, valid := badgePath(r.URL.Path)
	if r.URL.Path != "/v1/totals" && !valid {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if h.Reads == nil {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
	defer cancel()
	var body []byte
	var err error
	if r.URL.Path == "/v1/totals" {
		body, err = h.Reads.Totals(ctx, h.ReadsAccepted, h.Limits.Totals)
	} else {
		var result totals.Badge
		result, err = h.Reads.Badge(ctx, id, h.BadgeReadsAccepted, h.Limits.Badge)
		if ext == "svg" {
			body = result.SVG
		} else {
			body = result.JSON
		}
	}
	if errors.Is(err, totals.ErrDisabled) {
		w.WriteHeader(http.StatusGone)
		return
	}
	if errors.Is(err, totals.ErrRate) {
		h.Logs.Inc(logx.Limited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if err != nil {
		h.Logs.Inc(logx.Unavailable)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if ext == "svg" {
		h.Logs.Inc(logx.Rendered)
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=600")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
