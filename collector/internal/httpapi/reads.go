package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

func badgePath(path string) (string, string, bool) {
	if strings.HasPrefix(path, "/r/") {
		name := strings.TrimPrefix(path, "/r/")
		if validBadgeHandle(name) {
			return name, "html", true
		}
		return "", "", false
	}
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
	return name, ext, validBadgeHandle(name)
}

func validBadgeHandle(name string) bool {
	if len(name) != 26 {
		return false
	}
	for _, c := range []byte(name) {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func (h *Handler) read(w http.ResponseWriter, r *http.Request) {
	id, ext, valid := badgePath(r.URL.Path)
	if r.URL.Path != "/v1/totals" && !valid {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if ext == "html" {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	// Keep ServeHTTP's no-store policy for totals, badge JSON and badge images alike.
	if h.Reads == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), totals.MaxWait)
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
		} else if ext == "html" && err == nil {
			body, err = renderReport(result.JSON)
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
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if ext == "svg" {
		h.Logs.Inc(logx.Rendered)
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	} else if ext == "html" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
