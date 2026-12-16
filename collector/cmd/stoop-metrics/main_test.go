package main

import (
	"os"
	"testing"
)

func environment(t *testing.T) {
	t.Helper()
	emulator, present := os.LookupEnv("FIRESTORE_EMULATOR_HOST")
	if err := os.Unsetenv("FIRESTORE_EMULATOR_HOST"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = os.Setenv("FIRESTORE_EMULATOR_HOST", emulator)
		}
	})
	for k, v := range map[string]string{"PKEY_SECRET": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "GOOGLE_CLOUD_PROJECT": "local-test", "FIRESTORE_DATABASE": "(default)", "REPORTS_ACCEPTED": "true", "DEVELOPER_REPORTS_ACCEPTED": "false", "READS_ACCEPTED": "true", "BADGE_READS_ACCEPTED": "false", "AUTH_ROUTES_ACCEPTED": "false", "CLAIM_ROUTE_ACCEPTED": "true", "PUBLIC_ORIGIN": "https://metrics.stoop.build", "DELETE_AUDIENCE": "https://metrics.stoop.build/v1/delete", "REPORT_AUDIENCE": "https://metrics.stoop.build/v1/reports", "REPORT_DENIED": "none", "PORT": "8080"} {
		t.Setenv(k, v)
	}
}

func TestRequiredConfiguration(t *testing.T) {
	environment(t)
	c, err := readConfig()
	if err != nil || len(c.key) != 32 || !c.reports || c.developer || !c.reads || c.authRoutes {
		t.Fatalf("config invalid: %v", err)
	}
	for _, tc := range []struct{ name, value string }{{"PKEY_SECRET", "bad"}, {"GOOGLE_CLOUD_PROJECT", ""}, {"REPORTS_ACCEPTED", "maybe"}, {"DEVELOPER_REPORTS_ACCEPTED", "maybe"}, {"READS_ACCEPTED", ""}, {"READS_ACCEPTED", "maybe"}, {"PUBLIC_ORIGIN", "http://example.com"}, {"PUBLIC_ORIGIN", "https://user:secret@example.com"}, {"DELETE_AUDIENCE", ""}, {"DELETE_AUDIENCE", "https://metrics.stoop.build"}, {"DELETE_AUDIENCE", "http://metrics.stoop.build/v1/delete"}, {"DELETE_AUDIENCE", "https://user:secret@metrics.stoop.build/v1/delete"}, {"PORT", "0"}} {
		t.Run(tc.name+tc.value, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			if _, err := readConfig(); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestRejectsEmulatorVariable(t *testing.T) {
	for _, value := range []string{"", "127.0.0.1:8080"} {
		t.Run(value, func(t *testing.T) {
			environment(t)
			t.Setenv("FIRESTORE_EMULATOR_HOST", value)
			if _, err := readConfig(); err == nil {
				t.Fatal("emulator variable accepted")
			}
		})
	}
}

func TestReadsSwitchFalseAndUnset(t *testing.T) {
	environment(t)
	t.Setenv("READS_ACCEPTED", "false")
	c, err := readConfig()
	if err != nil || c.reads {
		t.Fatalf("false reads switch: config=%v err=%v", c.reads, err)
	}
	if err := os.Unsetenv("READS_ACCEPTED"); err != nil {
		t.Fatal(err)
	}
	if c, err = readConfig(); err == nil || c.reads {
		t.Fatalf("unset reads switch: config=%v err=%v", c.reads, err)
	}
}

func TestAuthRoutesSwitch(t *testing.T) {
	environment(t)
	for _, tc := range []struct {
		value string
		want  bool
	}{{"false", false}, {"true", true}} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("AUTH_ROUTES_ACCEPTED", tc.value)
			c, err := readConfig()
			if err != nil || c.authRoutes != tc.want {
				t.Fatalf("auth route switch %q: config=%v err=%v", tc.value, c.authRoutes, err)
			}
		})
	}
	for _, tc := range []struct {
		name, value, wantError string
	}{
		{"empty", "", "required configuration missing"},
		{"invalid", "maybe", "invalid auth route switch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUTH_ROUTES_ACCEPTED", tc.value)
			if _, err := readConfig(); err == nil || err.Error() != tc.wantError {
				t.Fatalf("auth route switch %q: err=%v, want %q", tc.value, err, tc.wantError)
			}
		})
	}
	t.Run("unset", func(t *testing.T) {
		t.Setenv("AUTH_ROUTES_ACCEPTED", "true")
		if err := os.Unsetenv("AUTH_ROUTES_ACCEPTED"); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(); err == nil || err.Error() != "required configuration missing" {
			t.Fatalf("unset auth route switch: err=%v", err)
		}
	})
}

func TestLongDeniedIdentifiers(t *testing.T) {
	environment(t)
	t.Setenv("REPORT_DENIED", "repo:123456789012345678901,owner:123456789012345678901")
	if _, err := readConfig(); err != nil {
		t.Fatal(err)
	}
}

func TestReportConfiguration(t *testing.T) {
	environment(t)
	for _, tc := range []struct{ key, value string }{
		{"REPORT_DENIED", ""},
		{"REPORT_DENIED", "*"},
		{"REPORT_DENIED", "repo:1,repo:1"},
		{"REPORT_DENIED", "repo:0"},
		{"REPORT_DENIED", "repo:01"},
		{"REPORT_DENIED", "owner:02"},
		{"REPORT_DENIED", "repo:1, owner:3"},
		{"REPORT_DENIED", "repo:1:2"},
		{"REPORT_DENIED", "other:1"},
		{"CLAIM_ROUTE_ACCEPTED", ""},
		{"CLAIM_ROUTE_ACCEPTED", "maybe"},
		{"REPORT_AUDIENCE", ""},
		{"REPORT_AUDIENCE", "http://metrics.stoop.build/v1/reports"},
		{"REPORT_AUDIENCE", "https://metrics.stoop.build"},
		{"REPORT_AUDIENCE", "https://metrics.stoop.build/v1/delete"},
		{"REPORT_AUDIENCE", "https://metrics.stoop.build/v1/reports?"},
		{"BADGE_READS_ACCEPTED", ""},
		{"BADGE_READS_ACCEPTED", "maybe"},
		{"CLAIM_ROUTE_ACCEPTED", "TRUE"},
		{"REPORTS_ACCEPTED", "1"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := readConfig(); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}
