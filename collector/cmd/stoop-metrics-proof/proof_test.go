package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/httpapi"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type proofVerifier struct{}

func (proofVerifier) Verify(_ context.Context, token string) (string, error) {
	if token == "secret-marker" {
		return "Example/Repo", nil
	}
	return "", oidc.ErrInvalid
}
func proofServer(t *testing.T, accepted bool, mutate string) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	db := memory.New()
	h := &httpapi.Handler{Reads: totals.New(db, nil), ClaimVerifier: proofVerifier{}, DeleteVerifier: proofVerifier{}, Store: db, Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: accepted}
	output := &bytes.Buffer{}
	var claims atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/totals" {
			t.Error("proof called totals")
			w.WriteHeader(500)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/reports" {
			body, _ := io.ReadAll(r.Body)
			if _, err := schema.Decode(body); err == nil {
				t.Error("proof sent a valid report")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if mutate == "media" && strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(204)
				return
			}
		}
		if mutate == "redirect" && strings.HasSuffix(r.URL.Path, ".svg") {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		capture := httptest.NewRecorder()
		h.ServeHTTP(capture, r)
		for k, v := range capture.Header() {
			w.Header()[k] = v
		}
		data := capture.Body.Bytes()
		if mutate == "svg" && strings.HasSuffix(r.URL.Path, ".svg") && capture.Code == 200 {
			data = append(append([]byte(nil), data...), byte('x'))
		}
		if mutate == "json" && strings.HasSuffix(r.URL.Path, ".json") && capture.Code == 200 {
			data = append(append([]byte(nil), data[:len(data)-1]...), []byte(",\"extra\":1}")...)
		}
		if mutate == "claim" && r.URL.Path == "/v1/claim" && capture.Code == 200 && claims.Add(1) == 2 {
			data = []byte(`{"badge":"bbbbbbbbbbbbbbbbbbbbbbbbbb"}`)
		}
		w.WriteHeader(capture.Code)
		_, _ = w.Write(data)
	}))
	return server, output
}
func runProof(t *testing.T, server *httptest.Server, output *bytes.Buffer, accepted bool, claim bool) error {
	t.Helper()
	base, err := parseOrigin(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p := runner{client: client, origin: base, audience: "https://metrics.stoop.build", accepted: accepted, out: output, token: func(_ context.Context, audience string) (string, error) {
		if audience == "https://metrics.stoop.build" {
			return "secret-marker", nil
		}
		return "wrong-audience", nil
	}}
	return p.run(context.Background(), claim)
}
func TestSafeProofAgainstRealHandler(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		server, out := proofServer(t, accepted, "")
		err := runProof(t, server, out, accepted, true)
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "secret-marker") {
			t.Fatal("token leaked")
		}
	}
}
func TestProofRejectsBrokenResponses(t *testing.T) {
	for _, kind := range []string{"media", "svg", "redirect", "json", "claim"} {
		t.Run(kind, func(t *testing.T) {
			server, out := proofServer(t, true, kind)
			defer server.Close()
			if err := runProof(t, server, out, true, kind == "claim"); err == nil {
				t.Fatal("bad response accepted")
			}
		})
	}
}
func TestOriginAndTokenEndpointValidation(t *testing.T) {
	for _, origin := range []string{"http://example.com", "https://user@example.com", "https://example.com/path", "https://example.com?x=1"} {
		if _, err := parseOrigin(origin); err == nil {
			t.Fatalf("accepted %s", origin)
		}
	}
	if _, err := parseOrigin("http://127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1:9/token")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "secret-marker")
	if _, err := actionsToken(&http.Client{})(context.Background(), "x"); err == nil {
		t.Fatal("untrusted token endpoint accepted")
	}
}

func TestBadgeAgeAccountsForBothCaches(t *testing.T) {
	for _, tc := range []struct {
		age   time.Duration
		valid bool
	}{{18 * time.Minute, true}, {23 * time.Minute, false}} {
		asof := time.Now().UTC().Add(-tc.age)
		doc := badgeDocument{V: 1, AsOf: asof.Format(time.RFC3339), Last30: totals.Window{From: asof.AddDate(0, 0, -29).Format("2006-01-02"), To: asof.Format("2006-01-02")}}
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		err = checkedBadgeJSON(body, true)
		if (err == nil) != tc.valid {
			t.Fatalf("age=%s err=%v", tc.age, err)
		}
	}
}
