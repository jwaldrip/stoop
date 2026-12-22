package reportentry

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

//go:embed setup.html
var setupMain string

//go:embed setup.css
var setupCSS string

//go:embed setup.js
var setupJS string

// Setup is a repository with no report to show the reader.
type Setup struct {
	Repo  string // owner/repo, already validated
	Login string // the way to sign in or change account; empty once the reader may see an empty history
}

var (
	setupHead, setupMeta, setupTail string // the shell, up to its title, up to its main element, and after it
	setupBody                       *template.Template
	setupPolicy                     string
)

// Only the words are a template. The stylesheet and the script are written as they were hashed: a template
// drops their comments, and the policy would then refuse them.
func init() {
	shell := dress(css + setupCSS)
	head, rest, _ := strings.Cut(shell, "stoop reports</title>")
	meta, rest, _ := strings.Cut(rest, `<main id="report-entry">`)
	_, rest, _ = strings.Cut(rest, "__ENTRY_NAV__")
	plate, tail, _ := strings.Cut(rest, "</main>")
	setupHead, setupMeta = head, " · stoop reports</title>"+meta
	setupTail = "\n<script>" + setupJS + "</script>" + tail
	setupBody = template.Must(template.New("setup").Parse(strings.Replace(setupMain, "__ENTRY_PLATE__", strings.TrimSpace(plate), 1)))
	sum := sha256.Sum256([]byte(setupJS))
	setupPolicy = contentPolicy(css+setupCSS) + "'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; require-trusted-types-for 'script'; trusted-types 'none'; connect-src https://api.github.com/repos/"
}

// ServeSetup is the page for a repository with nothing to show, and for one the reader may not see: both get
// the same words, so the page never says that a repository exists. The reader's own browser asks GitHub what it
// shows anyone about the repository's workflow runs, and the policy lets it ask for nothing else.
func ServeSetup(w http.ResponseWriter, s Setup) {
	owner, name, _ := strings.Cut(s.Repo, "/")
	var body bytes.Buffer
	if err := setupBody.Execute(&body, struct {
		Setup
		Owner, Name string
	}{s, owner, name}); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	headers(w, setupPolicy+url.PathEscape(owner)+"/"+url.PathEscape(name)+"/actions/runs")
	for _, part := range []string{setupHead, html.EscapeString(s.Repo), setupMeta, body.String(), setupTail} {
		_, _ = w.Write([]byte(part))
	}
}
