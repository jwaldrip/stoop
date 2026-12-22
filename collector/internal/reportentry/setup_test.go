package reportentry

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var scriptElement = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

func setupPage(t *testing.T, s Setup) (http.Header, string) {
	t.Helper()
	w := httptest.NewRecorder()
	ServeSetup(w, s)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	return w.Header(), w.Body.String()
}

// The policy names the stylesheet and the script by their hashes, so a browser drops either one unless the bytes
// served are the bytes hashed. The script may ask GitHub for this repository's workflow runs and for nothing else.
func TestSetupIsServedUnderItsOwnPolicy(t *testing.T) {
	h, page := setupPage(t, Setup{Repo: "Example/widgets.go", Login: "/auth/login?return=%2FExample%2Fwidgets.go"})
	hash := func(element *regexp.Regexp) string {
		found := element.FindAllStringSubmatch(page, -1)
		if len(found) != 1 {
			t.Fatalf("%d elements match %s", len(found), element)
		}
		sum := sha256.Sum256([]byte(found[0][1]))
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	want := "default-src 'none'; style-src " + hash(styleElement) + "; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; script-src " + hash(scriptElement) +
		"; require-trusted-types-for 'script'; trusted-types 'none'; connect-src https://api.github.com/repos/Example/widgets.go/actions/runs"
	if got := h.Get("Content-Security-Policy"); got != want {
		t.Errorf("policy %q\nwant   %q", got, want)
	}
	for key, value := range map[string]string{"Cache-Control": "no-store", "Content-Type": "text/html; charset=utf-8", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow"} {
		if h.Get(key) != value {
			t.Errorf("%s: %q", key, h.Get(key))
		}
	}
	wants(t, page, "<title>Example/widgets.go · stoop reports</title>", `data-repo="Example/widgets.go"`, `href="https://github.com/Example/widgets.go/actions"`,
		`href="https://github.com/apps/stoop-reports/installations/new"`, `href="https://stoop.build/docs/ci.html#hosted-history"`, "jwaldrip/stoop/ci-report@v0", ".github/workflows/stoop-report.yml")
	refuses(t, page, "__ENTRY", "ZgotmplZ", ` style="`, ` onclick`, `src="http`, "\u2013", "\u2014")
	// Text only, and never an address that GitHub's answer supplied.
	refuses(t, setupJS, "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "html_url", "jobs_url")

	// A name nobody validated cannot add a directive or an element.
	h, page = setupPage(t, Setup{Repo: `a/b; script-src *"><script>x</script>`})
	if policy := h.Get("Content-Security-Policy"); strings.Count(policy, "script-src") != 1+strings.Count(policy, "%20script-src") || strings.Contains(policy, "*") {
		t.Errorf("the name reached the policy: %q", policy)
	}
	if n := strings.Count(page, "<script>"); n != 1 {
		t.Errorf("%d script elements", n)
	}
}

// Signing in is offered whenever the reader may only lack access, in words that say nothing of what exists. A reader
// who has access to an empty history is told so instead.
func TestSetupOffersSignInUnlessTheHistoryIsEmpty(t *testing.T) {
	_, page := setupPage(t, Setup{Repo: "example/widgets", Login: "/auth/login?return=%2Fexample%2Fwidgets"})
	wants(t, page, `<a href="/auth/login?return=%2Fexample%2Fwidgets">Sign in with GitHub</a>`)
	wants(t, words(page), "No Stoop report to show here. This repository may not publish one yet, or its report may be private.", "Publish the first report",
		"Your account or organization must be enrolled, and installing the App alone publishes nothing.")

	_, page = setupPage(t, Setup{Repo: "example/widgets"})
	wants(t, words(page), "No run attempts from the last 90 days.", "Publish the next report")
	refuses(t, page, "/auth/login", "its report may be private")
}
