// Package reportentry serves the signed-out pages without private history.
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

// lookup is the way to one project's report: a named repository or project, or a report's own address, never a list
// of them.
const lookup = `<p>Enter a GitHub repository, a GitLab project as gitlab.com/group/project, or the report address a CI job printed. For a GitHub repository with no report you can read, you’ll see setup steps and any public runs GitHub returns. Sign in to read a private report.</p>
<form action="/" method="get">
<label for="repo">Repository, project or report address</label>
<input id="repo" name="repo" type="text" required autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="owner/repository">
<button type="submit">Open report</button>
</form>`

const chooser = `<div class="entry-nav">
<h1>Open a CI report</h1>
` + lookup + `
</div>`

var (
	badgePage, directoryPage []byte
	policy                   = contentPolicy(css)
)

func init() {
	base := dress(css)
	badgePage = []byte(strings.Replace(base, "__ENTRY_NAV__", legacy, 1))
	directoryPage = []byte(strings.Replace(base, "__ENTRY_NAV__", chooser, 1))
}

// dress is the page around a stylesheet: the bar, the icon and the plate, all inline.
func dress(style string) string {
	return strings.NewReplacer(
		"__ENTRY_STYLE__", style,
		"__ENTRY_ICON__", IconData(),
		"__ENTRY_PHOTO__", base64.StdEncoding.EncodeToString(photo),
		"__ENTRY_LOGO__", strings.ReplaceAll(logo, `fill="#15181c"`, `fill="currentColor"`),
	).Replace(page)
}

// lookupTargets is where the lookup may lead. A browser holds the whole chain of redirects to the form's
// policy, and for a private report the chain ends at GitHub's sign-in.
const lookupTargets = "'self' https://github.com"

// contentPolicy allows that one stylesheet and inline images. The caller adds where forms may go.
func contentPolicy(style string) string {
	sum := sha256.Sum256([]byte(style))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action "
}

// Serve keeps the old link independent of whether its repository exists.
// Only the reports origin handles the named repository form.
func Serve(w http.ResponseWriter, directory bool) {
	body, form := badgePage, "'none'"
	if directory {
		body, form = directoryPage, lookupTargets
	}
	headers(w, policy+form)
	_, _ = w.Write(body)
}

func headers(w http.ResponseWriter, policy string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", policy)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow")
}
