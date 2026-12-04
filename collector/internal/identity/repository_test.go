package identity

import "testing"

func TestRepositoryProject(t *testing.T) {
	got, err := RepositoryProject("Example/Repo")
	if err != nil || got != "d5ff5842e5e50453552bd60a9cc2518eb1ee4b6458f0b51ffaf35990b010eaa1" {
		t.Fatalf("project=%s err=%v", got, err)
	}
	for _, bad := range []string{"a/b/c", "..", "../repo", "a/..", "a/%20", "a/", "/b"} {
		if _, err := RepositoryProject(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestRepositoryIDProject(t *testing.T) {
	for id, want := range map[string]string{
		"1461965814": "b7252d3d84088b91f178d16ec466c7600b5bdb842fe49d1a4b26b4b16730e700",
		"1296269":    "a3bf9391bf9672d65bf7b98c0ab2a3e51fe9553e59a4dc913ea96953e4098232",
	} {
		got, err := RepositoryIDProject(id)
		if err != nil || got != want {
			t.Fatalf("id=%q got=%q err=%v", id, got, err)
		}
	}
	for _, id := range []string{"", "0", "01", "-1", " 1", "123456789012345678901"} {
		if _, err := RepositoryIDProject(id); err == nil {
			t.Fatalf("accepted %q", id)
		}
	}
}
