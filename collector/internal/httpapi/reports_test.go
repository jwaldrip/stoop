package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

func sample(source string) []byte {
	r := schema.Report{V: 1, Source: source, Report: strings.Repeat("a", 32), Seq: 1, Project: strings.Repeat("b", 64), Counters: schema.Counters{Checks: 1}}
	b, _ := json.Marshal(r)
	return b
}
func fixture() *Handler {
	return &Handler{Ingest: ingest.New(memory.New(), make([]byte, 32), nil), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: true, DeveloperReportsAccepted: true}
}
func request(h *Handler, body []byte, contentType string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestStatusAndBodyRules(t *testing.T) {
	h := fixture()
	valid := sample(schema.GitHubActions)
	for i := range 2 {
		w := request(h, valid, "application/json")
		if w.Code != 204 || w.Body.Len() != 0 {
			t.Fatalf("iteration %d: %d", i, w.Code)
		}
	}
	cases := []struct {
		name    string
		body    []byte
		content string
		code    int
	}{
		{"bad media", valid, "text/plain", 415}, {"malformed", []byte(`{"bad":1}`), "application/json", 400}, {"oversized", bytes.Repeat([]byte("x"), 1025), "application/json", 413},
		{"duplicate", bytes.Replace(valid, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1), "application/json", 400},
		{"extra", bytes.Replace(valid, []byte(`"v":1`), []byte(`"v":1,"extra":1`), 1), "application/json", 400},
		{"source", sample("invalid"), "application/json", 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := request(fixture(), tc.body, tc.content)
			if w.Code != tc.code {
				t.Fatalf("got %d", w.Code)
			}
			if w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("unsafe error response")
			}
		})
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(bytes.Repeat([]byte("x"), 1025)))
	r.ContentLength = -1
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatalf("chunked limit=%d", w.Code)
	}
	r = httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(valid))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	w = httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatalf("encoding=%d", w.Code)
	}
	h = fixture()
	h.ReportsAccepted = false
	if got := request(h, valid, "application/json").Code; got != 410 {
		t.Fatalf("disabled=%d", got)
	}
	h = fixture()
	h.DeveloperReportsAccepted = false
	if got := request(h, sample(schema.Developer), "application/json").Code; got != 410 {
		t.Fatalf("developer=%d", got)
	}
	if got := request(h, valid, "application/json").Code; got != 204 {
		t.Fatalf("CI=%d", got)
	}
	r = httptest.NewRequest(http.MethodGet, "/v1/reports", nil)
	w = httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 405 {
		t.Fatalf("method=%d", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, "/other", nil)
	w = httptest.NewRecorder()
	fixture().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("path=%d", w.Code)
	}
}

type panicStore struct{ store.Store }

func (panicStore) Update(context.Context, func(store.Tx) error) error {
	panic("planted-secret-in-panic")
}
func TestLogsNeverContainRequestOrPanic(t *testing.T) {
	h := fixture()
	h.Ingest = ingest.New(panicStore{memory.New()}, make([]byte, 32), nil)
	body := sample(schema.GitHubActions)
	r := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Planted", "planted-header-secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || w.Body.Len() != 0 {
		t.Fatalf("panic response=%d", w.Code)
	}
	var logs bytes.Buffer
	h.Logs.Flush(&logs)
	for _, marker := range []string{string(body), strings.Repeat("a", 32), strings.Repeat("b", 64), "planted-header-secret", "planted-secret-in-panic"} {
		if strings.Contains(logs.String(), marker) {
			t.Fatalf("request value in logs")
		}
	}
}
func TestInstanceLimit(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := fixture()
	h.Limits = limits.New(func() time.Time { return now })
	body := sample(schema.GitHubActions)
	for range 300 {
		if got := request(h, body, "application/json").Code; got != 204 {
			t.Fatalf("unexpected status %d", got)
		}
	}
	if got := request(h, body, "application/json").Code; got != 429 {
		t.Fatalf("limit=%d", got)
	}
	now = now.Add(time.Minute)
	if got := request(h, body, "application/json").Code; got != 204 {
		t.Fatalf("refill=%d", got)
	}
}
