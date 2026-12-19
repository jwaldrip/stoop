//go:build e2e && linux

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/httpapi"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type audienceVerifier struct{ audience string }

func (v audienceVerifier) Verify(_ context.Context, token string) (oidc.Identity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "eyJhbGciOiJub25lIn0" || parts[2] != "dGVzdA" {
		return oidc.Identity{}, oidc.ErrInvalid
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return oidc.Identity{}, oidc.ErrInvalid
	}
	var claims struct {
		Audience string `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Audience != v.audience {
		return oidc.Identity{}, oidc.ErrInvalid
	}
	return oidc.Identity{Repository: "Example/Repo", RepositoryID: "1296269", OwnerID: "42", CheckRunID: "123", EventName: "push", Ref: "refs/heads/main", WorkflowRef: "Example/Repo/.github/workflows/ci.yml@refs/heads/main"}, nil
}

func TestClientReportsRealChecks(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := exec.Command("cargo", "build", "--bin", "stoop")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	binary := filepath.Join(root, "target/debug/stoop")
	db := memory.New()
	key := make([]byte, 32)
	handler := &httpapi.Handler{Ingest: ingest.New(db, key, nil), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: true, DeveloperReportsAccepted: true, ReportPolicy: &httpapi.ReportPolicy{}}
	var mu sync.Mutex
	var bodies [][]byte
	var statuses []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		mu.Lock()
		bodies = append(bodies, append([]byte(nil), b...))
		mu.Unlock()
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, r)
		mu.Lock()
		statuses = append(statuses, recorder.Code)
		mu.Unlock()
		for name, values := range recorder.Header() {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	}))
	defer server.Close()
	audience := server.URL + "/v1/reports"
	handler.ReportVerifier = audienceVerifier{audience: audience}
	var tokenMu sync.Mutex
	var tokenRequests int
	var tokenError error
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenMu.Lock()
		defer tokenMu.Unlock()
		tokenRequests++
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer request-secret" || r.URL.Query().Get("audience") != audience {
			tokenError = errors.New("token request did not carry the expected credentials and audience")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		claims, _ := json.Marshal(map[string]string{"aud": audience})
		token := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(claims) + ".dGVzdA"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"value": token})
	}))
	defer tokenServer.Close()
	wrapperDir := t.TempDir()
	wrapper := `#!/bin/sh
IFS= read -r first || exit 1
case "$first" in
  'url = "https://token.actions.githubusercontent.com/token?'*)
    first="url = \"$LOOPBACK_TOKEN_URL?${first#*'/token?'}"
    ;;
esac
{ printf '%s\n' "$first"; cat; } | /usr/bin/curl "$@" --proto '=http,https'
`
	if err := os.WriteFile(filepath.Join(wrapperDir, "curl"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if out, err := exec.Command("git", "-C", work, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	runner := t.TempDir()
	for range 2 {
		cmd := exec.Command(binary, "run", "--key", "sample", "--", "sh", "-c", "sleep 1")
		cmd.Dir = work
		cmd.Env = []string{"PATH=" + wrapperDir + ":/usr/bin:/bin", "GITHUB_ACTIONS=true", "RUNNER_TEMP=" + runner, "GITHUB_SERVER_URL=https://github.com", "GITHUB_REPOSITORY=Example/Repo", "STOOP_REPORT=on", "STOOP_REPORT_URL=" + audience, "ACTIONS_ID_TOKEN_REQUEST_URL=https://token.actions.githubusercontent.com/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=request-secret", "LOOPBACK_TOKEN_URL=" + tokenServer.URL + "/token"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("stoop: %v %s", err, out)
		}
		mu.Lock()
		if len(bodies) == 0 {
			mu.Unlock()
			t.Fatalf("stoop made no report: %s", out)
		}
		body := bodies[len(bodies)-1]
		mu.Unlock()
		if !strings.Contains(string(out), string(body)) {
			t.Fatalf("printed body differs from request")
		}
	}
	mu.Lock()
	count := len(bodies)
	gotStatuses := append([]int(nil), statuses...)
	var last []byte
	if count == 2 {
		last = append([]byte(nil), bodies[1]...)
	}
	mu.Unlock()
	if count != 2 {
		t.Fatalf("requests=%d", count)
	}
	if len(gotStatuses) != 2 || gotStatuses[0] != http.StatusNoContent || gotStatuses[1] != http.StatusNoContent {
		t.Fatalf("report statuses=%v", gotStatuses)
	}
	tokenMu.Lock()
	gotTokenRequests, gotTokenError := tokenRequests, tokenError
	tokenMu.Unlock()
	if gotTokenError != nil || gotTokenRequests != 2 {
		t.Fatalf("token requests=%d err=%v", gotTokenRequests, gotTokenError)
	}
	var report schema.Report
	if err := json.Unmarshal(last, &report); err != nil {
		t.Fatal(err)
	}
	if report.Checks != 2 || report.Skipped != 1 || report.SavedMS <= 0 {
		t.Fatalf("counters=%+v", report.Counters)
	}
	if report.BaselineMS == nil || *report.BaselineMS <= report.SavedMS {
		t.Fatal("the baseline must include the original run as well as the skip")
	}
	if report.WorkMS == nil || *report.WorkMS <= 0 || *report.BaselineMS-*report.WorkMS != *report.WorkMS {
		t.Fatal("one run and its replay should count twice in Full and once in Stooped")
	}
	project, err := identity.RepositoryIDProject("1296269")
	if err != nil {
		t.Fatal(err)
	}
	want, err := identity.PKey(key, project)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	jobSum := sha256.Sum256([]byte("stoop metrics job v1\n1296269\n123"))
	jobID := hex.EncodeToString(jobSum[:16])
	err = db.Update(t.Context(), func(tx store.Tx) error {
		job, ok, err := tx.Job(jobID)
		if err != nil {
			return err
		}
		timing := store.Timed{
			Jobs: 1, Checks: 2, SavedMS: report.SavedMS, OverheadMS: report.OverheadMS, BaselineMS: *report.BaselineMS,
			Work: store.Work{Jobs: 1, BaselineMS: *report.BaselineMS, WorkMS: *report.WorkMS},
		}
		found = ok && job.PKey == want && job.Counters == report.Counters &&
			job.Timed != nil && *job.Timed == timing
		return nil
	})
	if err != nil || !found {
		t.Fatal("stored job did not match report")
	}
	response, err := http.Post(server.URL+"/v1/reports", "application/json", bytes.NewReader(last))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusGone {
		t.Fatalf("unauthenticated replay status=%d", response.StatusCode)
	}
}
