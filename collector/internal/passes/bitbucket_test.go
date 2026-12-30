package passes

import (
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

// A Bitbucket project is given a key only when its token does not call it
// private and anyone can read it.
func TestSessionReleasesKeysForPublicBitbucketProjects(t *testing.T) {
	h, _ := sessionFixture(t)
	h.Release[ciauth.Bitbucket] = true
	job := func(tenant, source, visibility string) ciauth.Identity {
		h.Allowlist[tenant] = nil
		return ciauth.Identity{Provider: ciauth.Bitbucket, Tenant: tenant, RunID: "1", RunAttempt: 1, Source: source, Visibility: visibility, Trusted: true, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	}
	// The fixture's one public source.
	const open, hidden = "github.com/owner/repo", "github.com/owner/private"
	verifier := h.Verifier.(tenantVerifier)
	verifier["open"] = job("bitbucket:w:open", open, "")
	verifier["claimed-private"] = job("bitbucket:w:claimed", open, "private")
	verifier["claimed-public"] = job("bitbucket:w:hidden", hidden, "public")

	const none = `{"custody":"none"}`
	if code, custody, key := session(t, h, "open", none); code != 200 || custody != "stoop" || key == "" {
		t.Fatalf("public project: %d %s", code, custody)
	}
	for _, token := range []string{"claimed-private", "claimed-public"} {
		if code, refusal, key := session(t, h, token, none); code != 403 || refusal != "custody" || key != "" {
			t.Errorf("%s: %d %s key=%t", token, code, refusal, key != "")
		}
	}
	// The source is signed, so a job may not name one.
	if code, _, _ := session(t, h, "open", `{"custody":"none","source":"`+open+`"}`); code != 400 {
		t.Errorf("named source: %d", code)
	}
}
