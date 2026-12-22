package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/httpapi"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

const (
	proofToken         = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.eyJldmVudF9uYW1lIjoicHVzaCIsInJlZiI6InJlZnMvaGVhZHMvbWFpbiIsInJlcG9zaXRvcnkiOiJFeGFtcGxlL1JlcG8iLCJyZXBvc2l0b3J5X2lkIjoiMTIzIiwicmVwb3NpdG9yeV9vd25lcl9pZCI6IjQ1NiIsIndvcmtmbG93X3JlZiI6IkV4YW1wbGUvUmVwby8uZ2l0aHViL3dvcmtmbG93cy9jaS55bWxAcmVmcy9oZWFkcy9tYWluIn0.AA"
	wrongAudienceToken = "d3Jvbmc.YXVkaWVuY2U.AA"
)

type proofVerifier struct{}

func (proofVerifier) Verify(_ context.Context, token string) (oidc.Identity, error) {
	if token == proofToken {
		return oidc.Identity{Repository: "Example/Repo", RepositoryID: "123", OwnerID: "456", CheckRunID: "789", EventName: "push", Ref: "refs/heads/main", WorkflowRef: "Example/Repo/.github/workflows/ci.yml@refs/heads/main"}, nil
	}
	return oidc.Identity{}, oidc.ErrInvalid
}

func proofServer(t *testing.T, accepted, readsAccepted, authRoutesAccepted bool, mutate string) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	db := memory.New()
	h := &httpapi.Handler{Reads: totals.New(db, nil, nil), ClaimVerifier: proofVerifier{}, DeleteVerifier: proofVerifier{}, ReportVerifier: proofVerifier{}, ReportPolicy: &httpapi.ReportPolicy{}, Store: db, Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: accepted, ReadsAccepted: readsAccepted, BadgeReadsAccepted: readsAccepted, AuthRoutesAccepted: authRoutesAccepted, ClaimRouteAccepted: authRoutesAccepted}
	output := &bytes.Buffer{}
	var claims atomic.Int64
	var claimComplete atomic.Bool
	var firstTotals string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/reports" {
			body, _ := io.ReadAll(r.Body)
			if _, err := schema.Decode(body); err == nil {
				t.Error("proof sent a valid report")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			authorization := r.Header.Get("Authorization")
			if (mutate == "report-audience" && authorization == "Bearer "+wrongAudienceToken) ||
				(mutate == "report-signature" && authorization == "Bearer "+strings.TrimSuffix(proofToken, "AA")+"BA") ||
				(mutate == "report-foreign" && foreignClaims(authorization)) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if mutate == "delegation" && r.Header.Get("X-Stoop-Source-Check-Run-Id") != "" {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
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
		authRequestKey := ""
		if strings.HasPrefix(mutate, "auth-") && (r.URL.Path == "/v1/claim" || r.URL.Path == "/v1/delete") {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			authRequestKey = strings.Join([]string{r.URL.Path, r.Method, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)}, "|")
		}
		capture := httptest.NewRecorder()
		h.ServeHTTP(capture, r)
		for k, v := range capture.Header() {
			w.Header()[k] = v
		}
		if mutate == "disabled-cache" && capture.Code == http.StatusGone && strings.HasPrefix(r.URL.Path, "/b/") {
			w.Header().Set("Cache-Control", "public, max-age=600")
		}
		data := capture.Body.Bytes()
		if r.Method == http.MethodGet && r.Header.Get("Cookie") == "" && capture.Code == http.StatusOK {
			if (mutate == "visitor-totals" && r.URL.Path == "/v1/totals") ||
				(claimComplete.Load() && mutate == "visitor-svg" && strings.HasSuffix(r.URL.Path, ".svg")) {
				w.Header().Set("Cache-Control", "public, max-age=600")
			}
			if claimComplete.Load() && mutate == "visitor-wrong-image" && strings.HasSuffix(r.URL.Path, ".svg") {
				data = []byte("<svg/>")
			}
		}
		if capture.Code == http.StatusOK && r.URL.Path == "/v1/totals" {
			switch mutate {
			case "totals-cache":
				w.Header().Set("Cache-Control", "public, max-age=600")
			case "totals-stale", "totals-unchanged":
				var doc totals.Response
				if err := json.Unmarshal(data, &doc); err != nil {
					t.Error(err)
				}
				if mutate == "totals-stale" {
					doc.AsOf = time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339)
				} else if firstTotals == "" {
					firstTotals = doc.AsOf
				} else {
					doc.AsOf = firstTotals
				}
				data, _ = json.Marshal(doc)
			}
		}
		if capture.Code == http.StatusOK && strings.HasPrefix(r.URL.Path, "/b/") {
			switch mutate {
			case "badge-svg-cache":
				if strings.HasSuffix(r.URL.Path, ".svg") {
					w.Header().Set("Cache-Control", "public, max-age=3600")
				}
			}
		}
		if r.URL.Path == "/v1/totals" {
			switch mutate {
			case "totals-status":
				capture.Code = http.StatusServiceUnavailable
			case "totals-cors":
				w.Header().Del("Access-Control-Allow-Origin")
			case "totals-json":
				data = append(append([]byte(nil), data...), byte('x'))
			}
		}
		switch mutate {
		case "auth-status|" + authRequestKey:
			capture.Code = http.StatusUnauthorized
		case "auth-body|" + authRequestKey:
			data = []byte("unexpected")
		case "auth-cache|" + authRequestKey:
			w.Header().Set("Cache-Control", "public, max-age=600")
		case "auth-nosniff|" + authRequestKey:
			w.Header().Del("X-Content-Type-Options")
		case "auth-allow|" + authRequestKey:
			w.Header().Set("Allow", http.MethodPost)
		case "auth-empty-allow|" + authRequestKey:
			w.Header().Set("Allow", "")
		}
		if mutate == "disabled-body" && capture.Code == http.StatusGone && strings.HasPrefix(r.URL.Path, "/b/") {
			data = []byte("unexpected")
		}
		if mutate == "disabled-status" && capture.Code == http.StatusGone && strings.HasPrefix(r.URL.Path, "/b/") {
			capture.Code = http.StatusOK
		}
		if r.URL.Path == "/v1/claim" && capture.Code == http.StatusOK {
			claimComplete.Store(true)
		}
		if mutate == "svg" && strings.HasSuffix(r.URL.Path, ".svg") && capture.Code == 200 {
			data = append(append([]byte(nil), data...), byte('x'))
		}
		if strings.HasSuffix(r.URL.Path, ".json") && strings.HasPrefix(r.URL.Path, "/b/") {
			switch mutate {
			case "json-status":
				capture.Code = http.StatusOK
			case "json-body":
				data = []byte("leak")
			case "json-cache":
				w.Header().Set("Cache-Control", "public, max-age=600")
			}
		}
		if strings.HasPrefix(r.URL.Path, "/r/") && r.Method == http.MethodPost && mutate == "entry-method" {
			capture.Code = http.StatusOK
		}
		if strings.HasPrefix(r.URL.Path, "/r/") && r.Method == http.MethodGet && capture.Code == http.StatusOK {
			switch mutate {
			case "entry-status":
				capture.Code = http.StatusFound
			case "entry-leak":
				data = append(append([]byte(nil), data...), []byte("private data")...)
			case "entry-claimed-leak":
				if claimComplete.Load() {
					data = append(append([]byte(nil), data...), []byte(r.URL.Path)...)
				}
			case "entry-cache":
				w.Header().Set("Cache-Control", "public, max-age=600")
			case "entry-csp":
				w.Header().Set("Content-Security-Policy", "default-src *")
			case "entry-referrer":
				w.Header().Del("Referrer-Policy")
			case "entry-robots":
				w.Header().Del("X-Robots-Tag")
			case "entry-location":
				w.Header().Set("Location", "/elsewhere")
			}
		}
		if mutate == "claim" && r.URL.Path == "/v1/claim" && capture.Code == 200 && claims.Add(1) == 2 {
			data = []byte(`{"badge":"bbbbbbbbbbbbbbbbbbbbbbbbbb"}`)
		}
		w.WriteHeader(capture.Code)
		_, _ = w.Write(data)
	}))
	return server, output
}

// foreignClaims reports whether the bearer token is the genuine token with rewritten claims.
func foreignClaims(authorization string) bool {
	token := strings.TrimPrefix(authorization, "Bearer ")
	got, want := strings.Split(token, "."), strings.Split(proofToken, ".")
	return len(got) == 3 && got[0] == want[0] && got[1] != want[1] && got[2] == want[2]
}

func runProof(t *testing.T, server *httptest.Server, output *bytes.Buffer, accepted, readsAccepted, authRoutesAccepted, claim bool) error {
	t.Helper()
	base, err := parseOrigin(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	tokenCalls := 0
	p := runner{client: client, origin: base, audience: "https://metrics.stoop.build", reportAudience: "https://metrics.stoop.build/v1/reports", reportToken: true, accepted: accepted, readsAccepted: readsAccepted, badgeReadsAccepted: readsAccepted, authRoutesAccepted: authRoutesAccepted, claimRouteAccepted: authRoutesAccepted, out: output, token: func(_ context.Context, audience string) (string, error) {
		tokenCalls++
		if audience == "https://metrics.stoop.build" || audience == "https://metrics.stoop.build/v1/reports" {
			return proofToken, nil
		}
		return wrongAudienceToken, nil
	}}
	err = p.run(context.Background(), claim)
	wantTokens := 0
	if accepted {
		wantTokens += 2
	}
	if authRoutesAccepted && claim {
		wantTokens += 2
	}
	if err == nil && tokenCalls != wantTokens {
		t.Errorf("minted %d tokens, want %d", tokenCalls, wantTokens)
	}
	return err
}

func TestProofClaimEnabledDeleteDisabled(t *testing.T) {
	db := memory.New()
	key := make([]byte, 32)
	project, err := identity.RepositoryIDProject("123")
	if err != nil {
		t.Fatal(err)
	}
	handle, err := identity.PKey(key, project)
	if err != nil {
		t.Fatal(err)
	}
	report := schema.Report{V: 1, Source: schema.GitHubActions, Report: strings.Repeat("a", 32), Seq: 1, Project: project, Counters: schema.Counters{Checks: 2}}
	if changed, err := ingest.New(db, key, nil).Accept(context.Background(), report, project); err != nil || !changed {
		t.Fatalf("seeding local counters: changed=%t err=%v", changed, err)
	}
	h := &httpapi.Handler{Reads: totals.New(db, nil, nil), ClaimVerifier: proofVerifier{}, DeleteVerifier: proofVerifier{}, ReportPolicy: &httpapi.ReportPolicy{}, Store: db, Key: key, Limits: limits.New(nil), Logs: &logx.Counters{}, ClaimRouteAccepted: true, BadgeReadsAccepted: true}
	server := httptest.NewServer(h)
	defer server.Close()
	base, err := parseOrigin(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	p := runner{client: server.Client(), origin: base, audience: "https://metrics.stoop.build", claimRouteAccepted: true, badgeReadsAccepted: true, out: &out, token: func(_ context.Context, audience string) (string, error) {
		if audience == "https://metrics.stoop.build" {
			return proofToken, nil
		}
		return wrongAudienceToken, nil
	}}
	if err := p.run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ok claimed badge shows reported CI jobs") || strings.Contains(out.String(), handle) {
		t.Fatalf("expected populated badge without handle: %q", out.String())
	}
}

func TestSafeProofAgainstRealHandler(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		for _, readsAccepted := range []bool{true, false} {
			for _, authRoutesAccepted := range []bool{true, false} {
				server, out := proofServer(t, accepted, readsAccepted, authRoutesAccepted, "")
				err := runProof(t, server, out, accepted, readsAccepted, authRoutesAccepted, true)
				server.Close()
				if err != nil {
					t.Fatalf("reports=%t reads=%t auth=%t: %v", accepted, readsAccepted, authRoutesAccepted, err)
				}
				if strings.Contains(out.String(), proofToken) {
					t.Fatal("token leaked")
				}
				if !strings.Contains(out.String(), "ok safe endpoint checks\n") {
					t.Fatalf("missing safe checks: %q", out.String())
				}
				if strings.Contains(out.String(), "ok unauthorized delegation returns 403\n") != accepted {
					t.Fatalf("reports=%t delegation check output=%q", accepted, out.String())
				}
				if !authRoutesAccepted {
					if !strings.Contains(out.String(), "ok claim checks skipped: claim route disabled\n") || strings.Contains(out.String(), "ok claimed badge read skipped") {
						t.Fatalf("disabled auth output=%q", out.String())
					}
					continue
				}
				if readsAccepted && !strings.Contains(out.String(), "claimed badge empty: CI intake unverified") {
					t.Fatalf("empty badge misreported: %q", out.String())
				}
				skipped := strings.Contains(out.String(), "ok claimed badge read skipped")
				if skipped == readsAccepted || !strings.Contains(out.String(), "ok claim checks\n") {
					t.Fatalf("reads=%t output=%q", readsAccepted, out.String())
				}
			}
		}
	}
}

func TestProofRejectsBrokenResponses(t *testing.T) {
	for _, kind := range []string{"media", "svg", "redirect", "json-status", "json-body", "json-cache", "entry-status", "entry-method", "entry-leak", "entry-cache", "entry-csp", "entry-referrer", "entry-robots", "entry-location", "claim", "entry-claimed-leak"} {
		t.Run(kind, func(t *testing.T) {
			server, out := proofServer(t, true, true, true, kind)
			defer server.Close()
			if err := runProof(t, server, out, true, true, true, kind == "claim" || kind == "entry-claimed-leak"); err == nil {
				t.Fatal("bad response accepted")
			}
		})
	}
}

func TestProofRejectsReportVerificationBypasses(t *testing.T) {
	for _, mutation := range []string{"report-audience", "report-signature", "report-foreign", "delegation"} {
		t.Run(mutation, func(t *testing.T) {
			server, out := proofServer(t, true, false, false, mutation)
			defer server.Close()
			if err := runProof(t, server, out, true, false, false, false); err == nil {
				t.Fatal("report verification bypass accepted")
			}
		})
	}
}

func TestForeignReportTokensRewriteClaimsAndKeepTheSignature(t *testing.T) {
	parts := strings.Split(proofToken, ".")
	tokens, err := foreignReportTokens(parts)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"foreign repository report": {"repository_id": "1", "repository_owner_id": "2", "repository": "example/foreign"},
		"foreign branch report":     {"ref": "refs/heads/feature", "event_name": "pull_request"},
		"foreign workflow report":   {"workflow_ref": "example/foreign/.github/workflows/x.yml@refs/heads/main"},
	}
	if len(tokens) != len(want) {
		t.Fatalf("tokens=%d", len(tokens))
	}
	for _, item := range tokens {
		got := strings.Split(item.token, ".")
		if len(got) != 3 || got[0] != parts[0] || got[2] != parts[2] || got[1] == parts[1] {
			t.Fatalf("%s: header and signature must match the genuine token and the claims must differ", item.label)
		}
		raw, err := base64.RawURLEncoding.DecodeString(got[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if err := json.Unmarshal(raw, &claims); err != nil {
			t.Fatal(err)
		}
		for name, value := range want[item.label] {
			if claims[name] != value {
				t.Fatalf("%s: %s=%v", item.label, name, claims[name])
			}
		}
	}
	for _, bad := range [][]string{{"a", "!", "c"}, {"a", base64.RawURLEncoding.EncodeToString([]byte("not json")), "c"}, {"a", base64.RawURLEncoding.EncodeToString([]byte("{}")), "c"}} {
		if _, err := foreignReportTokens(bad); err == nil {
			t.Fatalf("accepted claims %q", bad[1])
		}
	}
}

func TestRejectsStaleVisitorResponsesEvenWhenOriginIsFresh(t *testing.T) {
	for mutation, message := range map[string]string{
		"visitor-totals":      "totals: invalid headers",
		"visitor-svg":         "claimed badge SVG: invalid headers",
		"visitor-wrong-image": "claimed badge SVG: unexpected content",
	} {
		t.Run(mutation, func(t *testing.T) {
			t.Parallel()
			server, out := proofServer(t, false, true, true, mutation)
			defer server.Close()
			if err := runProof(t, server, out, false, true, true, true); err == nil || !strings.Contains(err.Error(), message) {
				t.Fatalf("expected %q, got %v", message, err)
			}
		})
	}
}

func TestDisabledOriginChecksUseFreshHostingCacheKeys(t *testing.T) {
	server, out := proofServer(t, false, false, false, "")
	defer server.Close()
	seen := map[string]bool{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			cookie, err := r.Cookie("__session")
			if err != nil || !validBadgeID(cookie.Value) || seen[cookie.Value] {
				// Simulate a cached canonical response or a reused cache key.
				w.WriteHeader(http.StatusOK)
				return
			}
			seen[cookie.Value] = true
		}
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(server.URL, "http://")
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		for key, values := range resp.Header {
			w.Header()[key] = values
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxy.Close()
	for range 2 {
		if err := runProof(t, proxy, out, false, false, false, false); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) < 2 {
		t.Fatalf("got %d fresh cache keys", len(seen))
	}
	for nonce := range seen {
		if strings.Contains(out.String(), nonce) {
			t.Fatal("cache key leaked into proof output")
		}
	}
}

func TestProofRejectsBrokenDisabledReads(t *testing.T) {
	for _, kind := range []string{"disabled-status", "disabled-cache", "disabled-body", "json-status", "json-body", "json-cache", "entry-status", "entry-method", "entry-leak", "entry-cache", "entry-csp", "entry-referrer", "entry-robots", "entry-location"} {
		t.Run(kind, func(t *testing.T) {
			server, out := proofServer(t, false, false, true, kind)
			defer server.Close()
			if err := runProof(t, server, out, false, false, true, false); err == nil {
				t.Fatal("bad disabled read response accepted")
			}
		})
	}
}

func TestProofRejectsBrokenTotals(t *testing.T) {
	for _, mutation := range []string{"totals-status", "totals-cors", "totals-json", "totals-cache", "totals-stale", "totals-unchanged"} {
		t.Run(mutation, func(t *testing.T) {
			server, out := proofServer(t, false, true, false, mutation)
			defer server.Close()
			err := runProof(t, server, out, false, true, false, false)
			if err == nil {
				t.Fatal("invalid totals accepted")
			}
			if mutation == "totals-unchanged" && !strings.Contains(err.Error(), "totals: timestamp did not advance") {
				t.Fatalf("wrong failure: %v", err)
			}
			if mutation == "totals-stale" && !strings.Contains(err.Error(), "totals: stale response timestamp") {
				t.Fatalf("wrong failure: %v", err)
			}
		})
	}
}

func TestProofCLIBadgeAndReportFlags(t *testing.T) {
	if runProofCLIChild(t) {
		return
	}
	for _, tc := range []struct {
		name    string
		args    []string
		message string
	}{
		{"missing badge switch", nil, "badge-reads-accepted must be true or false"},
		{"invalid badge switch", []string{"-badge-reads-accepted", "yes"}, "badge-reads-accepted must be true or false"},
		{"wrong report audience", []string{"-badge-reads-accepted", "false", "-report-token", "-report-audience", "https://wrong.example/v1/reports"}, "report audience must equal origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-test.run=^TestProofCLIBadgeAndReportFlags$", "--", "-origin", "http://127.0.0.1:1", "-reports-accepted", "false", "-reads-accepted", "false", "-auth-routes-accepted", "false", "-claim-route-accepted", "false"}
			args = append(args, tc.args...)
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "STOOP_PROOF_TEST_PROCESS=1")
			out, err := cmd.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 2 || !strings.Contains(string(out), tc.message) {
				t.Fatalf("invalid flags accepted: %v, output=%s", err, out)
			}
		})
	}
}

func TestProofRejectsMismatchedReadSwitch(t *testing.T) {
	for _, readsAccepted := range []bool{true, false} {
		server, out := proofServer(t, false, readsAccepted, true, "")
		if err := runProof(t, server, out, false, !readsAccepted, true, false); err == nil {
			t.Fatalf("incorrect read switch accepted: %t", readsAccepted)
		}
		server.Close()
	}
}

func TestProofRejectsMismatchedAuthRoutesSwitch(t *testing.T) {
	for _, authRoutesAccepted := range []bool{true, false} {
		server, out := proofServer(t, false, false, authRoutesAccepted, "")
		if err := runProof(t, server, out, false, false, !authRoutesAccepted, false); err == nil {
			t.Fatalf("incorrect auth routes switch accepted: %t", authRoutesAccepted)
		}
		server.Close()
	}
}

func TestProofRejectsBrokenDisabledAuthRoutes(t *testing.T) {
	variants := []struct {
		name, label, method, authorization, contentType, body string
	}{
		{"get", "GET", http.MethodGet, "", "", ""},
		{"missing-token", "missing token", http.MethodPost, "", "application/json", "{}"},
		{"malformed-token", "malformed token", http.MethodPost, "Bearer not-a-token", "application/json", "{}"},
		{"valid-looking-token", "valid-looking token", http.MethodPost, "Bearer e30.e30.AA", "application/json", "{}"},
	}
	faults := []struct{ name, message string }{
		{"status", "unexpected response"},
		{"body", "unexpected error body"},
		{"cache", "invalid headers"},
		{"nosniff", "invalid headers"},
		{"allow", "unexpected Allow header"},
		{"empty-allow", "unexpected Allow header"},
	}
	for _, path := range []string{"/v1/claim", "/v1/delete"} {
		for _, variant := range variants {
			for _, fault := range faults {
				t.Run(strings.TrimPrefix(path, "/")+"/"+variant.name+"/"+fault.name, func(t *testing.T) {
					mutate := strings.Join([]string{"auth-" + fault.name, path, variant.method, variant.authorization, variant.contentType, variant.body}, "|")
					server, out := proofServer(t, false, false, false, mutate)
					defer server.Close()
					want := "disabled " + path + " " + variant.label + ": " + fault.message
					if err := runProof(t, server, out, false, false, false, false); err == nil || err.Error() != want {
						t.Fatalf("got %v, want %q", err, want)
					}
				})
			}
		}
	}
}

func runProofCLIChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv("STOOP_PROOF_TEST_PROCESS") != "1" {
		return false
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
			main()
			return true
		}
	}
	t.Fatal("missing child arguments")
	return false
}

func TestProofCLIReadSwitch(t *testing.T) {
	if runProofCLIChild(t) {
		return
	}
	for _, tc := range []struct {
		name, value string
		reads       bool
		valid       bool
	}{
		{"enabled", "true", true, true},
		{"disabled", "false", false, true},
		{"missing", "", false, false},
		{"malformed", "maybe", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := proofServer(t, false, tc.reads, false, "")
			defer server.Close()
			args := []string{"-test.run=^TestProofCLIReadSwitch$", "--", "-origin", server.URL, "-reports-accepted", "false", "-badge-reads-accepted", tc.value, "-auth-routes-accepted", "false", "-claim-route-accepted", "false"}
			if tc.value != "" {
				args = append(args, "-reads-accepted", tc.value)
			}
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "STOOP_PROOF_TEST_PROCESS=1")
			out, err := cmd.CombinedOutput()
			if tc.valid {
				if err != nil || !strings.Contains(string(out), "ok safe endpoint checks") {
					t.Fatalf("proof CLI: %v, output=%s", err, out)
				}
			} else {
				exit, ok := err.(*exec.ExitError)
				if !ok || exit.ExitCode() != 2 || !strings.Contains(string(out), "reads-accepted must be true or false") {
					t.Fatalf("invalid switch accepted: %v, output=%s", err, out)
				}
			}
		})
	}
}

func TestProofCLIAuthRoutesSwitch(t *testing.T) {
	if runProofCLIChild(t) {
		return
	}
	for _, tc := range []struct {
		name, value           string
		provided, auth, valid bool
	}{
		{"enabled", "true", true, true, true},
		{"disabled", "false", true, false, true},
		{"missing", "", false, false, false},
		{"empty", "", true, false, false},
		{"malformed", "maybe", true, false, false},
		{"uppercase", "TRUE", true, false, false},
		{"numeric", "1", true, false, false},
		{"whitespace", " true", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := proofServer(t, false, false, tc.auth, "")
			defer server.Close()
			args := []string{"-test.run=^TestProofCLIAuthRoutesSwitch$", "--", "-origin", server.URL, "-reports-accepted", "false", "-reads-accepted", "false", "-badge-reads-accepted", "false", "-claim-route-accepted", tc.value}
			if tc.provided {
				args = append(args, "-auth-routes-accepted", tc.value)
			}
			if tc.valid && !tc.auth {
				args = append(args, "-claim", "-claim-audience", server.URL)
			}
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "STOOP_PROOF_TEST_PROCESS=1", "ACTIONS_ID_TOKEN_REQUEST_URL=http://127.0.0.1:9/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=")
			out, err := cmd.CombinedOutput()
			if tc.valid {
				if err != nil || !strings.Contains(string(out), "ok safe endpoint checks") {
					t.Fatalf("proof CLI: %v, output=%s", err, out)
				}
				if !tc.auth && !strings.Contains(string(out), "ok claim checks skipped: claim route disabled") {
					t.Fatalf("disabled claim was not skipped: %s", out)
				}
			} else {
				exit, ok := err.(*exec.ExitError)
				if !ok || exit.ExitCode() != 2 || !strings.Contains(string(out), "proof: auth-routes-accepted must be true or false") {
					t.Fatalf("invalid auth routes switch accepted: %v, output=%s", err, out)
				}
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

func TestFreshTimestampRequestBounds(t *testing.T) {
	start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Second)
	for _, tc := range []struct {
		value time.Time
		valid bool
	}{
		{start.Add(-time.Minute), true},
		{end.Add(time.Minute), true},
		{start.Add(-time.Minute - time.Second), false},
		{end.Add(time.Minute + time.Second), false},
	} {
		_, err := checkedFreshTime(tc.value.Format(time.RFC3339), start, end)
		if (err == nil) != tc.valid {
			t.Fatalf("timestamp=%s err=%v", tc.value, err)
		}
	}
}

func TestProofRejectsCachedBadge(t *testing.T) {
	server, out := proofServer(t, false, true, true, "badge-svg-cache")
	defer server.Close()
	if err := runProof(t, server, out, false, true, true, false); err == nil {
		t.Fatal("cached badge accepted")
	}
}

func TestClaimedSVGCanonical(t *testing.T) {
	for _, value := range []int64{-1, 0, 1, 59_999, 60_000, 3_600_000, 3_660_000, 86_400_000, 604_800_000, 3_364_800_000, 31_536_000_000, 9_007_199_254_740_991} {
		image, err := badge.SVG("ci", &value)
		if err != nil {
			t.Fatal(err)
		}
		if populated, err := checkClaimedSVG(image); err != nil || !populated {
			t.Fatalf("value %d: populated=%t err=%v", value, populated, err)
		}
		image = append(image, 'x')
		if _, err := checkClaimedSVG(image); err == nil {
			t.Fatal("noncanonical badge accepted")
		}
	}
	image, err := badge.SVG("ci", nil)
	if err != nil {
		t.Fatal(err)
	}
	if populated, err := checkClaimedSVG(image); err != nil || populated {
		t.Fatalf("empty badge: populated=%t err=%v", populated, err)
	}
}
