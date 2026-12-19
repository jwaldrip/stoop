package main

import (
	"encoding/base64"
	"os"
	"strconv"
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
	t.Setenv("REPORTS_OWNERS", "")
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
	t.Setenv("REPORTS_OWNERS", "11")
	if _, err := readConfig(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REPORTS_OWNERS", "11,11")
	if _, err := readConfig(); err == nil {
		t.Fatal("disabled configuration accepted malformed owners")
	}
}

func TestEnabledConfiguration(t *testing.T) {
	productionEnv(t)
	for key, value := range map[string]string{"PUBLISH_ACCEPTED": "true", "VIEWS_ACCEPTED": "false", "GOOGLE_CLOUD_PROJECT": "test-project", "FIRESTORE_DATABASE": "reports", "PUBLIC_ORIGIN": "https://reports.stoop.build", "PUBLISH_AUDIENCE": "https://reports.stoop.build/v1/runs", "GITHUB_APP_ID": "123", "GITHUB_CLIENT_ID": "test", "APP_KEY": "placeholder", "OAUTH_SECRET": "test", "SESSION_KEY": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))} {
		t.Setenv(key, value)
	}
	ids := make([]string, 101)
	for i := range ids {
		ids[i] = strconv.Itoa(i + 1)
	}
	for _, owners := range [][]string{{"9999999999999999"}, {"5", "8", "3"}, ids[:100]} {
		t.Setenv("REPORTS_OWNERS", strings.Join(owners, ","))
		cfg, err := readConfig()
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range owners {
			if _, ok := cfg.owners[id]; !ok {
				t.Fatalf("missing owner %s", id)
			}
		}
	}
	for _, value := range []string{"", "0", "01", "+1", "-1", "1,1", "1,2,1", "1, 2", "1,2\n", ",1", "1,", "1,,2", "1,x", "10000000000000000", strings.Join(ids, ",")} {
		t.Setenv("REPORTS_OWNERS", value)
		if _, err := readConfig(); err == nil {
			t.Fatalf("accepted owner list %q", value)
		}
	}
	t.Setenv("PUBLISH_ACCEPTED", "false")
	t.Setenv("VIEWS_ACCEPTED", "true")
	t.Setenv("REPORTS_OWNERS", "")
	if _, err := readConfig(); err == nil {
		t.Fatal("enabled views without owners")
	}
	t.Setenv("REPORTS_OWNERS", "1,2")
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
