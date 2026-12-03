package main

import (
	"bytes"
	"context"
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

	"github.com/jwaldrip/stoop/collector/internal/httpapi"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

const proofToken = "c2VjcmV0.bWFya2Vy.AA"
const wrongAudienceToken = "d3Jvbmc.YXVkaWVuY2U.AA"

type proofVerifier struct{}

func (proofVerifier) Verify(_ context.Context, token string) (string, error) {
	if token == proofToken {
		return "Example/Repo", nil
	}
	return "", oidc.ErrInvalid
}
func proofServer(t *testing.T, accepted, readsAccepted bool, mutate string) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	db := memory.New()
	h := &httpapi.Handler{Reads: totals.New(db, nil), ClaimVerifier: proofVerifier{}, DeleteVerifier: proofVerifier{}, Store: db, Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: accepted, ReadsAccepted: readsAccepted}
	output := &bytes.Buffer{}
	var claims atomic.Int64
	var claimComplete atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !readsAccepted && claimComplete.Load() && strings.HasPrefix(r.URL.Path, "/b/") {
			t.Error("proof requested claimed badge while reads were disabled")
		}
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
		if mutate == "disabled-cache" && capture.Code == http.StatusGone && strings.HasPrefix(r.URL.Path, "/b/") {
			w.Header().Set("Cache-Control", "public, max-age=600")
		}
		data := capture.Body.Bytes()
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
func runProof(t *testing.T, server *httptest.Server, output *bytes.Buffer, accepted, readsAccepted, claim bool) error {
	t.Helper()
	base, err := parseOrigin(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p := runner{client: client, origin: base, audience: "https://metrics.stoop.build", accepted: accepted, readsAccepted: readsAccepted, out: output, token: func(_ context.Context, audience string) (string, error) {
		if audience == "https://metrics.stoop.build" {
			return proofToken, nil
		}
		return wrongAudienceToken, nil
	}}
	return p.run(context.Background(), claim)
}
func TestSafeProofAgainstRealHandler(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		for _, readsAccepted := range []bool{true, false} {
			server, out := proofServer(t, accepted, readsAccepted, "")
			err := runProof(t, server, out, accepted, readsAccepted, true)
			server.Close()
			if err != nil {
				t.Fatalf("reports=%t reads=%t: %v", accepted, readsAccepted, err)
			}
			if strings.Contains(out.String(), proofToken) {
				t.Fatal("token leaked")
			}
			skipped := strings.Contains(out.String(), "ok claimed badge read skipped")
			if skipped == readsAccepted {
				t.Fatalf("reads=%t output=%q", readsAccepted, out.String())
			}
		}
	}
}
func TestProofRejectsBrokenResponses(t *testing.T) {
	for _, kind := range []string{"media", "svg", "redirect", "json", "claim"} {
		t.Run(kind, func(t *testing.T) {
			server, out := proofServer(t, true, true, kind)
			defer server.Close()
			if err := runProof(t, server, out, true, true, kind == "claim"); err == nil {
				t.Fatal("bad response accepted")
			}
		})
	}
}
func TestProofRejectsBrokenDisabledReads(t *testing.T) {
	for _, kind := range []string{"disabled-status", "disabled-cache", "disabled-body"} {
		t.Run(kind, func(t *testing.T) {
			server, out := proofServer(t, false, false, kind)
			defer server.Close()
			if err := runProof(t, server, out, false, false, false); err == nil {
				t.Fatal("bad disabled read response accepted")
			}
		})
	}
}

func TestProofRejectsMismatchedReadSwitch(t *testing.T) {
	for _, readsAccepted := range []bool{true, false} {
		server, out := proofServer(t, false, readsAccepted, "")
		if err := runProof(t, server, out, false, !readsAccepted, false); err == nil {
			t.Fatalf("incorrect read switch accepted: %t", readsAccepted)
		}
		server.Close()
	}
}

func TestProofCLIReadSwitch(t *testing.T) {
	if os.Getenv("STOOP_PROOF_TEST_PROCESS") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
				flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
				main()
				return
			}
		}
		t.Fatal("missing child arguments")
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
			server, _ := proofServer(t, false, tc.reads, "")
			defer server.Close()
			args := []string{"-test.run=^TestProofCLIReadSwitch$", "--", "-origin", server.URL, "-reports-accepted", "false"}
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
