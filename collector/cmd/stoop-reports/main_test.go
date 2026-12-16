package main

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func productionEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"FIRESTORE_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST"} {
		if original, ok := os.LookupEnv(name); ok {
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Setenv(name, original) })
		}
	}
	t.Setenv("REPORTS_REPOSITORIES", "")
	t.Setenv("PORT", "8080")
}

func TestDisabledRequiresNoVendorConfiguration(t *testing.T) {
	productionEnv(t)
	t.Setenv("PUBLISH_ACCEPTED", "")
	t.Setenv("VIEWS_ACCEPTED", "")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")
	t.Setenv("SESSION_KEY", "")
	cfg, err := readConfig()
	if err != nil || cfg.publish || cfg.views {
		t.Fatalf("disabled config: publish=%t views=%t err=%v", cfg.publish, cfg.views, err)
	}
}

func TestEnabledConfiguration(t *testing.T) {
	productionEnv(t)
	for key, value := range map[string]string{"PUBLISH_ACCEPTED": "true", "VIEWS_ACCEPTED": "false", "GOOGLE_CLOUD_PROJECT": "test-project", "FIRESTORE_DATABASE": "reports", "PUBLIC_ORIGIN": "https://reports.stoop.build", "PUBLISH_AUDIENCE": "https://reports.stoop.build/v1/runs", "GITHUB_APP_ID": "123", "GITHUB_CLIENT_ID": "test", "APP_KEY": "placeholder", "OAUTH_SECRET": "test", "SESSION_KEY": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))} {
		t.Setenv(key, value)
	}
	t.Setenv("REPORTS_REPOSITORIES", "1,2")
	cfg, err := readConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.repositories["1"] != "public" || cfg.repositories["2"] != "private" {
		t.Fatal("repository order did not bind pilot modes")
	}
	for _, value := range []string{"", "1", "1,1", "1,02", "1,2,3", "1,-2"} {
		t.Setenv("REPORTS_REPOSITORIES", value)
		if _, err := readConfig(); err == nil {
			t.Fatalf("accepted repository list %q", value)
		}
	}
	t.Setenv("REPORTS_REPOSITORIES", "1,2")
	t.Setenv("FIRESTORE_DATABASE", "other")
	if _, err := readConfig(); err == nil {
		t.Fatal("wrong database accepted")
	}
	t.Setenv("FIRESTORE_DATABASE", "reports")
	for _, key := range []string{"FIRESTORE_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST"} {
		t.Run(key, func(t *testing.T) {
			if _, err := readConfig(); err != nil {
				t.Fatal(err)
			}
			t.Setenv(key, "localhost")
			if _, err := readConfig(); err == nil {
				t.Fatal("emulator accepted")
			}
		})
	}
}
