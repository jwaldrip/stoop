package ciauth

import (
	"strconv"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

// A token names its own Bitbucket workspace, so the keys held for them are
// bounded: live ones stay, and ones holding nothing make room.
func TestBitbucketWorkspaceKeysAreBounded(t *testing.T) {
	v, err := New(Config{Audience: "https://passes.invalid", Bitbucket: true}, oidc.New("https://passes.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := func(i int) string {
		return "https://api.bitbucket.org/2.0/workspaces/w" + strconv.Itoa(i) + "/pipelines-config/identity/oidc"
	}
	for i := range maxBitbucketKeys {
		v.caches[issuer(i)] = &keyCache{expires: time.Now().Add(time.Hour)}
	}
	v.caches[buildkiteIssuer] = &keyCache{}
	if v.roomForWorkspace() {
		t.Fatal("made room by dropping live keys")
	}
	v.caches[issuer(0)].expires = time.Time{}
	v.caches[issuer(1)].expires, v.caches[issuer(1)].pending = time.Time{}, make(chan struct{})
	if !v.roomForWorkspace() || v.caches[issuer(0)] != nil || v.caches[issuer(1)] == nil || v.caches[buildkiteIssuer] == nil {
		t.Fatal("did not drop exactly the workspace holding no keys")
	}
}
