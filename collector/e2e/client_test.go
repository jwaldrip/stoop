//go:build e2e && linux

package e2e

import (
	"bytes"
	"encoding/json"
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
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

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
	handler := &httpapi.Handler{Ingest: ingest.New(db, key, nil), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: true, DeveloperReportsAccepted: true}
	var mu sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		mu.Lock()
		bodies = append(bodies, append([]byte(nil), b...))
		mu.Unlock()
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	runner := t.TempDir()
	for range 2 {
		cmd := exec.Command(binary, "run", "--key", "sample", "--", "sh", "-c", "sleep 1")
		cmd.Dir = work
		cmd.Env = []string{"PATH=/usr/bin:/bin", "GITHUB_ACTIONS=true", "RUNNER_TEMP=" + runner, "GITHUB_SERVER_URL=https://github.com", "GITHUB_REPOSITORY=Example/Repo", "STOOP_REPORT=on", "STOOP_REPORT_URL=" + server.URL + "/v1/reports"}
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
	var last []byte
	if count == 2 {
		last = append([]byte(nil), bodies[1]...)
	}
	mu.Unlock()
	if count != 2 {
		t.Fatalf("requests=%d", count)
	}
	var report schema.Report
	if err := json.Unmarshal(last, &report); err != nil {
		t.Fatal(err)
	}
	if report.Checks != 2 || report.Skipped != 1 || report.SavedMS <= 0 {
		t.Fatalf("counters=%+v", report.Counters)
	}
	want, err := identity.PKey(key, "d5ff5842e5e50453552bd60a9cc2518eb1ee4b6458f0b51ffaf35990b010eaa1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	err = db.Update(t.Context(), func(tx store.Tx) error {
		job, ok, err := tx.Job(report.Report)
		if err != nil {
			return err
		}
		found = ok && job.PKey == want && job.Counters == report.Counters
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
	if response.StatusCode != 204 {
		t.Fatalf("duplicate status=%d", response.StatusCode)
	}
}
