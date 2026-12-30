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
		v.caches[issuer(i)] = &keyCache{expires: time.Now().Add(time.Hour), proven: true}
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

// Discovery happens before a signature is checked, so made-up workspaces must
// neither crowd out real ones nor make the service fetch without bound.
func TestUnprovenBitbucketWorkspacesAreRationed(t *testing.T) {
	v, err := New(Config{Audience: "https://passes.invalid", Bitbucket: true}, oidc.New("https://passes.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v.now = func() time.Time { return now }
	issuer := func(i int) string {
		return "https://api.bitbucket.org/2.0/workspaces/w" + strconv.Itoa(i) + "/pipelines-config/identity/oidc"
	}
	v.caches[issuer(0)] = &keyCache{expires: now.Add(time.Hour), proven: true, added: now.Add(-time.Hour)}
	asked := 0
	for i := 1; i <= 3*maxUnprovenKeys; i++ {
		if i%coldPerMinute == 0 {
			now = now.Add(time.Minute)
		}
		if !v.roomForWorkspace() {
			continue
		}
		asked++
		v.caches[issuer(i)] = &keyCache{expires: now.Add(time.Hour), added: now}
	}
	if asked < maxUnprovenKeys || len(v.caches) != maxUnprovenKeys+1 || v.caches[issuer(0)] == nil {
		t.Fatalf("asked %d, holding %d", asked, len(v.caches))
	}
	now = now.Add(time.Minute)
	for i := range coldPerMinute {
		if !v.roomForWorkspace() {
			t.Fatalf("refused discovery %d of the minute", i)
		}
	}
	if v.roomForWorkspace() {
		t.Fatal("discovery is unbounded within a minute")
	}
}
