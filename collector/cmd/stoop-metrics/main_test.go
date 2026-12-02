package main

import "testing"

func environment(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{"PKEY_SECRET": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "GOOGLE_CLOUD_PROJECT": "local-test", "FIRESTORE_DATABASE": "(default)", "REPORTS_ACCEPTED": "true", "DEVELOPER_REPORTS_ACCEPTED": "false", "PUBLIC_ORIGIN": "https://metrics.stoop.build", "DELETE_AUDIENCE": "https://metrics.stoop.build/v1/delete", "PORT": "8080"} {
		t.Setenv(k, v)
	}
}
func TestRequiredConfiguration(t *testing.T) {
	environment(t)
	c, err := readConfig()
	if err != nil || len(c.key) != 32 || !c.reports || c.developer {
		t.Fatalf("config invalid: %v", err)
	}
	for _, tc := range []struct{ name, value string }{{"PKEY_SECRET", "bad"}, {"GOOGLE_CLOUD_PROJECT", ""}, {"REPORTS_ACCEPTED", "maybe"}, {"DEVELOPER_REPORTS_ACCEPTED", "maybe"}, {"PUBLIC_ORIGIN", "http://example.com"}, {"PUBLIC_ORIGIN", "https://user:secret@example.com"}, {"DELETE_AUDIENCE", ""}, {"DELETE_AUDIENCE", "https://metrics.stoop.build"}, {"DELETE_AUDIENCE", "http://metrics.stoop.build/v1/delete"}, {"DELETE_AUDIENCE", "https://user:secret@metrics.stoop.build/v1/delete"}, {"PORT", "0"}} {
		t.Run(tc.name+tc.value, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			if _, err := readConfig(); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}
