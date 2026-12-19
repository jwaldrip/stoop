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
	got, err := parseRepositories(`{"1278135054":null,"1461965814":2147483648}`, verifier)
	if err != nil || got["1278135054"] != passes.RepoQuota || got["1461965814"] != 2147483648 {
		t.Fatalf("quotas=%v err=%v", got, err)
	}
	for _, raw := range []string{`{}`, `{"0":null}`, `{"01":null}`, `{"123":0}`, `{"123":-1}`, `{"123":1.5}`, `{"123":9223372036854775808}`, `{"123":null,"123":null}`, `{"123":null} trailing`, `[]`} {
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
		"PASSES_REPOSITORIES": `{"1278135054":null,"1461965814":2147483648}`,
	} {
		t.Setenv(name, value)
	}
	t.Setenv("PASSES_SEALED", "true")
	cfg, err := readConfig()
	if err != nil || !cfg.enabled || !cfg.sealed || cfg.repositories["1278135054"] != passes.RepoQuota || cfg.repositories["1461965814"] != 2147483648 {
		t.Fatalf("config=%+v err=%v", cfg, err)
	}
	if cfg.requestsPerSecond != 10 {
		t.Fatalf("self-hosted rate: %d", cfg.requestsPerSecond)
	}
	for _, rate := range []string{"", "-1", "0", "31", "30.1", "NaN"} {
		t.Setenv("PASSES_REQUESTS_PER_SECOND", rate)
		if _, err := readConfig(); err == nil {
			t.Errorf("accepted invalid request rate %q", rate)
		}
	}
	t.Setenv("PASSES_REQUESTS_PER_SECOND", "30")
	if managed, err := readConfig(); err != nil || managed.requestsPerSecond != 30 {
		t.Fatalf("managed rate: %d, err: %v", managed.requestsPerSecond, err)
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
	t.Setenv("PASSES_REPOSITORIES", `{"1278135054":0}`)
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
}
