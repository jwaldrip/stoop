package reportentry

import (
	"bytes"
	"html/template"
	"net/http"
	"strings"
)

// SignInLink starts sign-in at one code host.
type SignInLink struct{ Label, URL string }

var signInBody = template.Must(template.New("signin").Parse(`<div class="entry-nav">
<h1>No report to show</h1>
<p>This project may not publish one yet, or its report may be private. To open a private report, sign in with an account that can read the source repository.</p>
{{range .}}<a href="{{.URL}}">{{.Label}}</a>
{{end}}<p class="again">Already signed in? Sign in again to switch accounts.</p>
</div>`))

// ServeSignIn answers for a report that is missing or that the reader may not
// see. Both get these words.
func ServeSignIn(w http.ResponseWriter, links []SignInLink) {
	var content bytes.Buffer
	if err := signInBody.Execute(&content, links); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	head, rest, _ := strings.Cut(dress(css), "stoop reports</title>")
	meta, rest, _ := strings.Cut(rest, `__ENTRY_NAV__`)
	headers(w, contentPolicy(css)+"'none'")
	w.WriteHeader(http.StatusNotFound)
	for _, part := range []string{head, "No report to show · stoop reports</title>", meta, content.String(), rest} {
		_, _ = w.Write([]byte(part))
	}
}
