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
