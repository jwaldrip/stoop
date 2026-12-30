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
	t.Setenv("REPORTS_REPOSITORIES", "")
	for _, name := range []string{"REPORTS_GITLAB", "REPORTS_CIRCLECI", "REPORTS_BUILDKITE", "REPORTS_BITBUCKET", "REPORTS_BITBUCKET_CLIENT_ID", "REPORTS_BITBUCKET_CLIENT_SECRET", "REPORTS_PROJECTS", "REPORTS_ISSUER", "REPORTS_SIGNING_KEY"} {
		t.Setenv(name, "")
	}
	t.Setenv("PORT", "8080")
}

func TestIssuerConfiguration(t *testing.T) {
	enabledEnv(t)
	t.Setenv("VIEWS_ACCEPTED", "true")
	cfg, err := readConfig()
	if err != nil || cfg.issue {
		t.Fatalf("issuer on without configuration: %v", err)
	}
	t.Setenv("REPORTS_ISSUER", "true")
	if _, err = readConfig(); err == nil {
		t.Fatal("issuer without a signing key")
	}
	t.Setenv("REPORTS_SIGNING_KEY", "pem")
	if cfg, err = readConfig(); err != nil || !cfg.issue || cfg.signingKey != "pem" {
		t.Fatalf("issuer: %v", err)
	}
	t.Setenv("VIEWS_ACCEPTED", "false")
	if _, err = readConfig(); err == nil {
		t.Fatal("issuer without views")
	}
}

func TestProviderConfiguration(t *testing.T) {
	enabledEnv(t)
	cfg, err := readConfig()
	if err != nil || cfg.providers.Enabled() {
		t.Fatalf("providers on without configuration: %v %+v", err, cfg.providers)
	}
	circle := "circleci:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222:github.com~acme~app"
	t.Setenv("REPORTS_GITLAB", `{"gitlab.com":"app-id"}`)
	t.Setenv("REPORTS_CIRCLECI", "true")
	t.Setenv("REPORTS_PROJECTS", "gitlab:gitlab.com:42,"+circle)
	cfg, err = readConfig()
	p := cfg.providers
	if err != nil || p.GitLab["gitlab.com"] != "app-id" || !p.CircleCI || p.Buildkite || !p.Projects["gitlab:gitlab.com:42"] || !p.Projects[circle] {
		t.Fatalf("providers: %v %+v", err, p)
	}
	bitbucket := "bitbucket:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222"
	t.Setenv("REPORTS_BITBUCKET", "true")
	t.Setenv("REPORTS_BITBUCKET_CLIENT_ID", "consumer")
	t.Setenv("REPORTS_BITBUCKET_CLIENT_SECRET", "consumer-secret")
	t.Setenv("REPORTS_PROJECTS", bitbucket)
	cfg, err = readConfig()
	if p = cfg.providers; err != nil || !p.Bitbucket || p.BitbucketClientID != "consumer" || p.BitbucketClientSecret != "consumer-secret" || !p.Projects[bitbucket] {
		t.Fatalf("Bitbucket: %v %+v", err, p)
	}
	for name, value := range map[string]string{
		"REPORTS_GITLAB":                  `{"github.com":"app-id"}`,
		"REPORTS_CIRCLECI":                "yes",
		"REPORTS_PROJECTS":                "github:acme/app",
		"REPORTS_BITBUCKET_CLIENT_SECRET": "", // A consumer needs its secret.
		"REPORTS_BITBUCKET_CLIENT_ID":     "a b",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := readConfig(); err == nil {
				t.Fatalf("accepted %s=%s", name, value)
			}
		})
	}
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

func enabledEnv(t *testing.T) {
	t.Helper()
	productionEnv(t)
	t.Setenv("REPORTS_OWNERS", "11")
	for key, value := range map[string]string{"PUBLISH_ACCEPTED": "true", "VIEWS_ACCEPTED": "false", "GOOGLE_CLOUD_PROJECT": "test-project", "FIRESTORE_DATABASE": "reports", "PUBLIC_ORIGIN": "https://reports.stoop.build", "PUBLISH_AUDIENCE": "https://reports.stoop.build/v1/runs", "GITHUB_APP_ID": "123", "GITHUB_CLIENT_ID": "test", "APP_KEY": "placeholder", "OAUTH_SECRET": "test", "SESSION_KEY": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))} {
		t.Setenv(key, value)
	}
}

func TestRepositoryConfiguration(t *testing.T) {
	enabledEnv(t)
	cfg, err := readConfig()
	if err != nil || len(cfg.repositories) != 0 {
		t.Fatal("unexpected repository admission without a list")
	}
	t.Setenv("REPORTS_REPOSITORIES", "43/9,9999999999999999/8888888888888888")
	cfg, err = readConfig()
	if err != nil || len(cfg.repositories) != 2 || cfg.repositories["9"] != "43" || cfg.repositories["8888888888888888"] != "9999999999999999" {
		t.Fatal("repository IDs did not map to their owners")
	}
	pairs := make([]string, 101)
	for i := range pairs {
		pairs[i] = "43/" + strconv.Itoa(i+1)
	}
	t.Setenv("REPORTS_REPOSITORIES", strings.Join(pairs[:100], ","))
	if cfg, err := readConfig(); err != nil || len(cfg.repositories) != 100 {
		t.Fatal("rejected the maximum repository list")
	}
	for name, value := range map[string]string{
		"missing slash": "43", "missing repository": "43/", "missing owner": "/9",
		"extra slash": "43/9/1", "empty entry": "43/9,", "space": " 43/9", "newline": "43/9\n",
		"sign": "+43/9", "name": "org/project", "zero owner": "0/9", "zero repository": "43/0",
		"leading owner zero": "043/9", "leading repository zero": "43/09",
		"long owner": "10000000000000000/9", "long repository": "43/10000000000000000",
		"duplicate pair": "43/9,43/9", "duplicate repository": "43/9,44/9",
		"owner overlap": "43/9,11/8", "too many": strings.Join(pairs, ","),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("REPORTS_REPOSITORIES", value)
			if _, err := readConfig(); err == nil || err.Error() != "invalid reports repositories" {
				t.Fatal("expected a generic invalid repository list error")
			}
		})
	}
	t.Setenv("PUBLISH_ACCEPTED", "false")
	t.Setenv("REPORTS_REPOSITORIES", "invalid")
	if _, err := readConfig(); err == nil || err.Error() != "invalid reports repositories" {
		t.Fatal("invalid list escaped validation with both switches off")
	}
	t.Setenv("REPORTS_OWNERS", "")
	t.Setenv("REPORTS_REPOSITORIES", "43/9")
	for _, key := range []string{"PUBLISH_ACCEPTED", "VIEWS_ACCEPTED"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "true")
			if _, err := readConfig(); err == nil || err.Error() != "missing reports owners" {
				t.Fatal("repository list replaced required owners")
			}
		})
	}
}

func TestEnabledConfiguration(t *testing.T) {
	enabledEnv(t)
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
