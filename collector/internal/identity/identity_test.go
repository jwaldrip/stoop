package identity

import (
	"strings"
	"testing"
)

func TestPKeyVectors(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	vectors := map[string]string{
		"d5ff5842e5e50453552bd60a9cc2518eb1ee4b6458f0b51ffaf35990b010eaa1": "xcgtpn6acuqzp2t6vefz63r7ar",
		"95be61e6d503f89bd18205f93cd6baa7192c895f3865b932a135054c761a84b5": "rcd5jzd54g2qxuwj77t5tv5mbm",
	}
	for project, want := range vectors {
		got, err := PKey(key, project)
		if err != nil || got != want {
			t.Fatalf("PKey = %q, %v", got, err)
		}
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("z", 64)} {
		if _, err := PKey(key, bad); err == nil {
			t.Fatal("accepted invalid identity")
		}
	}
	if _, err := PKey(key[:31], strings.Repeat("a", 64)); err == nil {
		t.Fatal("accepted invalid key")
	}
}
