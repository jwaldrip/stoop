package main

import (
	"os"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/passes"
)

func TestRepositoryQuotas(t *testing.T) {
	verifier, err := ciauth.New(ciauth.Config{Audience: "https://passes.invalid"}, oidc.New("https://passes.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseRepositories(`{"42":null,"43":2147483648}`, verifier)
	if q, ok := got["42"]; err != nil || !ok || q != nil || got["43"] == nil || *got["43"] != 2147483648 {
		t.Fatalf("quotas=%v err=%v", got, err)
	}
	for _, raw := range []string{
		`{}`, `{"0":null}`, `{"01":null}`, `{"123":0}`, `{"123":-1}`, `{"123":1.5}`,
		`{"123":1.0}`, `{"123":1e2}`, `{"123":"1"}`, `{"123":false}`, `{"123":{}}`,
		`{"123":9223372036854775808}`, `{"123":null,"123":null}`, `{"123":null} trailing`, `[]`,
	} {
		if _, err := parseRepositories(raw, verifier); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestReadConfigLoadsRepositoryAllowances(t *testing.T) {
	for _, name := range []string{"FIRESTORE_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "PASSES_IDLE_DAYS", "PASSES_REQUESTS_PER_SECOND"} {
		if original, ok := os.LookupEnv(name); ok {
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Setenv(name, original) })
		}
	}
	for name, value := range map[string]string{
		"GOOGLE_CLOUD_PROJECT": "test-project", "FIRESTORE_DATABASE": "(default)",
		"PASSES_BUCKET": "test-passes", "PASSES_ORIGIN": "https://passes.invalid",
		"PASSES_ACCOUNT": "run@example.invalid", "PASSES_ENABLED": "true", "PORT": "8080",
		"PASSES_REPOSITORIES": `{"42":null,"43":2147483648}`,
	} {
		t.Setenv(name, value)
	}
	t.Setenv("PASSES_SEALED", "true")
	cfg, err := readConfig()
	if q, ok := cfg.repositories["42"]; err != nil || !cfg.enabled || !cfg.sealed || !ok || q != nil || cfg.repositories["43"] == nil || *cfg.repositories["43"] != 2147483648 {
		t.Fatalf("config=%+v err=%v", cfg, err)
	}
	if cfg.requestsPerSecond != 0 {
		t.Fatalf("unexpected request limit: %d", cfg.requestsPerSecond)
	}
	for _, rate := range []string{"", "-1", "0", "31", "1.0", "30.1", `"1"`, "x", "NaN"} {
		t.Setenv("PASSES_REQUESTS_PER_SECOND", rate)
		if _, err := readConfig(); err == nil {
			t.Errorf("accepted invalid request rate %q", rate)
		}
	}
	for raw, want := range map[string]int{"1": 1, "30": 30} {
		t.Setenv("PASSES_REQUESTS_PER_SECOND", raw)
		if configured, err := readConfig(); err != nil || configured.requestsPerSecond != want {
			t.Fatalf("rate %s: %d, err: %v", raw, configured.requestsPerSecond, err)
		}
	}
	if cfg.idle != 7*24*time.Hour {
		t.Fatalf("default idle window: %v", cfg.idle)
	}
	for _, days := range []string{"", "0", "-1", "8", "1.5", "five", "999999999999999999"} {
		t.Setenv("PASSES_IDLE_DAYS", days)
		if _, err := readConfig(); err == nil {
			t.Errorf("accepted idle days %q", days)
		}
	}
	t.Setenv("PASSES_IDLE_DAYS", "5")
	if cfg, err := readConfig(); err != nil || cfg.idle != 5*24*time.Hour {
		t.Fatalf("configured idle window: %v err=%v", cfg.idle, err)
	}
	t.Setenv("PASSES_SEALED", "invalid")
	if _, err := readConfig(); err == nil {
		t.Fatal("accepted an invalid sealed switch")
	}
	t.Setenv("PASSES_SEALED", "false")
	if cfg, err := readConfig(); err != nil || cfg.sealed {
		t.Fatalf("plain mode rejected: %v", err)
	}
	t.Setenv("PASSES_REPOSITORIES", `{"42":0}`)
	if _, err := readConfig(); err == nil {
		t.Fatal("accepted a nonpositive quota")
	}
	t.Setenv("PASSES_PROVIDERS", `{"gitlab":{"issuer":"https://gitlab.example"}}`)
	t.Setenv("PASSES_REPOSITORIES", `{"42":null,"gitlab:gitlab.example:42":null}`)
	if cfg, err := readConfig(); err != nil || len(cfg.repositories) != 2 {
		t.Fatalf("provider configuration rejected: %v", err)
	}
	t.Setenv("PASSES_REPOSITORIES", `{"gitlab:other.example:42":null}`)
	if _, err := readConfig(); err == nil {
		t.Fatal("accepted an unconfigured GitLab host")
	}
	t.Setenv("PASSES_PROVIDERS", `{}`)
	t.Setenv("PASSES_REPOSITORIES", `{"gitlab:gitlab.example:42":null}`)
	if _, err := readConfig(); err == nil {
		t.Fatal("accepted an unconfigured provider")
	}

	// Hosted settings are all off unless set.
	t.Setenv("PASSES_REPOSITORIES", `{"42":null}`)
	if cfg, err := readConfig(); err != nil || cfg.open || cfg.openDailyBytes != 0 || cfg.deny != nil || cfg.providers.JobAudience != "" || cfg.release != nil ||
		cfg.openTenant != (passes.Limits{DailyOperations: 900_000, DailyDownloadBytes: 256 << 20, MaxAgeDays: 7}) ||
		cfg.openPool != (passes.Limits{DailyOperations: 9_000_000, DailyDownloadBytes: 2 << 30}) {
		t.Fatalf("hosted defaults: %+v err=%v", cfg, err)
	}
	for name, value := range map[string]string{
		"PASSES_OPEN_DAILY_OPERATIONS": "0", "PASSES_OPEN_DAILY_DOWNLOAD_BYTES": "x",
		"PASSES_OPEN_TENANT_DAILY_OPERATIONS": "-1", "PASSES_OPEN_TENANT_DAILY_DOWNLOAD_BYTES": "1.5",
		"PASSES_OPEN_MAX_AGE_DAYS": "8",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := readConfig(); err == nil {
				t.Errorf("accepted %s=%q", name, value)
			}
		})
	}
	for name, values := range map[string][]string{
		"PASSES_ADMISSION":        {"closed", "open"}, // Open needs a ceiling.
		"PASSES_OPEN_DAILY_BYTES": {"0", "-1", "1.5", "x"},
		"PASSES_DENY":             {"0", "42,", "gitlab:42", "circleci:a:b", " 42"},
		"PASSES_JOB_AUDIENCE":     {"http://passes.example", "https://passes.example/v1", "passes.example"},
	} {
		for _, value := range values {
			t.Setenv(name, value)
			if _, err := readConfig(); err == nil {
				t.Errorf("accepted %s=%q", name, value)
			}
		}
		t.Setenv(name, "")
	}
	t.Setenv("PASSES_ADMISSION", "open")
	t.Setenv("PASSES_OPEN_DAILY_BYTES", "1000")
	// A denied provider may be turned off without editing the list.
	t.Setenv("PASSES_DENY", "43,gitlab:gitlab.example:42")
	t.Setenv("PASSES_JOB_AUDIENCE", "https://passes.example")
	cfg, err = readConfig()
	if err != nil || !cfg.open || cfg.openDailyBytes != 1000 || !cfg.deny["43"] || !cfg.deny["gitlab:gitlab.example:42"] || cfg.providers.JobAudience != "https://passes.example" {
		t.Fatalf("hosted settings: %+v err=%v", cfg, err)
	}
	t.Setenv("PASSES_OPEN_QUOTA_BYTES", "2048")
	t.Setenv("PASSES_OPEN_REQUESTS_PER_SECOND", "5")
	t.Setenv("PASSES_SEALED", "true")
	t.Setenv("PASSES_KEY_RELEASE", "true")
	cfg, err = readConfig()
	if err != nil || cfg.openQuotaBytes != 2048 || cfg.openRequestsPerSecond != 5 || len(cfg.release) != 4 || !cfg.release["buildkite"] {
		t.Fatalf("limits and release: %+v err=%v", cfg, err)
	}
	// Bitbucket is given keys only when named.
	if cfg.release["bitbucket"] {
		t.Fatalf("release providers: %+v", cfg.release)
	}
	t.Setenv("PASSES_KEY_RELEASE_PROVIDERS", "github,bitbucket")
	if cfg, err = readConfig(); err != nil || len(cfg.release) != 2 || !cfg.release["bitbucket"] {
		t.Fatalf("release providers: %+v err=%v", cfg.release, err)
	}
	t.Setenv("PASSES_KEY_RELEASE_PROVIDERS", "github,gitlab")
	if cfg, err = readConfig(); err != nil || len(cfg.release) != 2 || cfg.release["buildkite"] {
		t.Fatalf("release providers: %+v err=%v", cfg.release, err)
	}
	for name, value := range map[string]string{
		"PASSES_KEY_RELEASE_PROVIDERS":    "github,jenkins",
		"PASSES_SEALED":                   "false",
		"PASSES_JOB_AUDIENCE":             "",
		"PASSES_OPEN_QUOTA_BYTES":         "0",
		"PASSES_OPEN_REQUESTS_PER_SECOND": "31",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := readConfig(); err == nil {
				t.Errorf("accepted %s=%q", name, value)
			}
		})
	}
}
