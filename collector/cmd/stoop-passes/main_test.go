package main

import (
	"os"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/passes"
)

func TestRepositoryQuotas(t *testing.T) {
	got, err := parseRepositories(`{"1278135054":null,"1461965814":2147483648}`)
	if err != nil || got["1278135054"] != passes.RepoQuota || got["1461965814"] != 2147483648 {
		t.Fatalf("quotas=%v err=%v", got, err)
	}
	for _, raw := range []string{`{}`, `{"0":null}`, `{"01":null}`, `{"123":0}`, `{"123":-1}`, `{"123":1.5}`, `{"123":9223372036854775808}`, `{"123":null,"123":null}`, `{"123":null} trailing`, `[]`} {
		if _, err := parseRepositories(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestReadConfigLoadsRepositoryAllowances(t *testing.T) {
	for _, name := range []string{"FIRESTORE_EMULATOR_HOST", "STORAGE_EMULATOR_HOST"} {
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
	cfg, err := readConfig()
	if err != nil || !cfg.enabled || cfg.repositories["1278135054"] != passes.RepoQuota || cfg.repositories["1461965814"] != 2147483648 {
		t.Fatalf("config=%+v err=%v", cfg, err)
	}
	t.Setenv("PASSES_REPOSITORIES", `{"1278135054":0}`)
	if _, err := readConfig(); err == nil {
		t.Fatal("accepted a nonpositive quota")
	}
}
