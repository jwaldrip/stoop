// Package reportentry serves the signed-out landing pages. Neither variant
// accepts a handle or repository, or needs to look up a visitor's data.
package reportentry

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
	"strings"
)

//go:embed entry.html
var page string

//go:embed entry.css
var css string

//go:embed city.webp
var photo []byte

//go:embed logo.svg
var logo string

//go:embed favicon-32.png
var icon []byte

// IconData is the same offline Stoop icon for the chooser, history and attempt pages.
func IconData() string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(icon)
}

const legacy = `<div class="entry-nav">
<h1>Repository reports</h1>
<p>This older badge link doesn’t identify the repository. Enter the GitHub owner and repository name on Stoop Reports to find its published runs.</p>
<p>Private reports require GitHub sign-in and permission to read the repository’s Actions runs.</p>
<a href="https://reports.stoop.build/">Find a repository report</a>
</div>`

const chooser = `<div class="entry-nav">
<h1>Open a CI report</h1>
<p>Enter a repository that publishes Stoop reports. Public reports open directly. For a private report, sign in with a GitHub account that can read its Actions runs.</p>
<form action="/" method="get">
<label for="repo">GitHub owner and repository</label>
<input id="repo" name="repo" type="text" required autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="owner/repository">
<button type="submit">Open report</button>
</form>
</div>`

var (
	badgePage, directoryPage []byte
	policy                   string
)

func init() {
	styleHash := sha256.Sum256([]byte(css))
	policy = "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(styleHash[:]) + "'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action "
	base := strings.NewReplacer(
		"__ENTRY_STYLE__", css,
		"__ENTRY_ICON__", IconData(),
		"__ENTRY_PHOTO__", base64.StdEncoding.EncodeToString(photo),
		"__ENTRY_LOGO__", strings.ReplaceAll(logo, `fill="#15181c"`, `fill="currentColor"`),
	).Replace(page)
	badgePage = []byte(strings.Replace(base, "__ENTRY_NAV__", legacy, 1))
	directoryPage = []byte(strings.Replace(base, "__ENTRY_NAV__", chooser, 1))
}

// Serve keeps the old link independent of whether its repository exists.
// Only the reports origin handles the named repository form.
func Serve(w http.ResponseWriter, directory bool) {
	body, form := badgePage, "'none'"
	if directory {
		body, form = directoryPage, "'self'"
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", policy+form)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	_, _ = w.Write(body)
}
