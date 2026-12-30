package reportentry

import (
	"bytes"
	_ "embed"
	"html"
	"html/template"
	"net/http"
	"strings"
	"time"
)

//go:embed project.css
var projectCSS string

//go:embed project.html
var projectMain string

// SignInLink starts sign-in at one code host.
type SignInLink struct{ Label, URL string }

// Project is the report of a project outside GitHub.
type Project struct {
	Source            string
	Public, Truncated bool
	JSON              string
	Runs              []ProjectRun
}

// ProjectRun sums the jobs of one run.
type ProjectRun struct {
	Run, SHA, Ref                  string
	Reported                       bool
	Updated                        time.Time
	Jobs                           int
	Commands, Skipped, Ran, Failed int64
	Saved                          time.Duration
}

var signInBody, projectBody = template.Must(template.New("signin").Parse(`<div class="entry-nav">
<h1>No report to show</h1>
<p>This project may not publish one yet, or its report may be private. To open a private report, sign in with an account that can read the source repository.</p>
{{range .}}<a href="{{.URL}}">{{.Label}}</a>
{{end}}<p class="again">Already signed in? Sign in again to switch accounts.</p>
</div>`)), template.Must(template.New("project").Funcs(template.FuncMap{
	"parts": func(source string) []string { return strings.Split(source, "/") },
	"short": func(sha string) string { return sha[:min(len(sha), 8)] },
	"day":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"took": func(d time.Duration) string {
		if d < time.Second {
			return d.Round(time.Millisecond).String()
		}
		return d.Round(time.Second).String()
	},
}).Parse(projectMain))

func serveShell(w http.ResponseWriter, status int, style, title string, body *template.Template, data any) {
	var content bytes.Buffer
	if err := body.Execute(&content, data); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	shell := dress(style)
	head, rest, _ := strings.Cut(shell, "stoop reports</title>")
	meta, rest, _ := strings.Cut(rest, `__ENTRY_NAV__`)
	headers(w, contentPolicy(style)+"'none'")
	w.WriteHeader(status)
	for _, part := range []string{head, html.EscapeString(title), " · stoop reports</title>", meta, content.String(), rest} {
		_, _ = w.Write([]byte(part))
	}
}

// ServeSignIn answers for a report that is missing or that the reader may not
// see. Both get these words.
func ServeSignIn(w http.ResponseWriter, links []SignInLink) {
	serveShell(w, http.StatusNotFound, css, "No report to show", signInBody, links)
}

// ServeProject shows the runs of a project the reader may see.
func ServeProject(w http.ResponseWriter, p Project) {
	serveShell(w, http.StatusOK, css+projectCSS, p.Source, projectBody, p)
}
