package hosted

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jwaldrip/stoop/collector/internal/reportentry"
)

// The hosted dashboard is one HTML page assembled from embedded files. Its style and script are
// inlined and pinned by hash in the page's own Content-Security-Policy. The JSON island contains
// either one attempt or a server-computed summary and the requested page of attempts.
//
// A project on another CI provider gets the same page as a GitHub repository. The template marks the
// few parts that differ, so words that hold only for GitHub are never sent to the other.

//go:embed dashboard.html dashboard.css dashboard.js dashboard-logo.svg dashboard-fog.webp
var dashboardFiles embed.FS

const (
	dashboardSchema  = "stoop.hosted.history/1"
	dashboardMaxRows = 100
	dashboardMaxNext = 1024
	dashboardToken   = "__DASHBOARD_"
	// The most a job rate can come to, in millionths of a dollar for one millisecond.
	dashboardMaxRate = 167
)

// dashboardSegment is literal page text, or the name of a token filled per request.
type dashboardSegment struct {
	text  string
	token string
}

type dashboardPage struct {
	segments []dashboardSegment
	csp      string
}

// dashboardPages is the page as a GitHub repository gets it, and as a project elsewhere does.
type dashboardPages struct{ github, project dashboardPage }

// dashboardHead is what the page's own markup says of its data. provider is nil for GitHub.
type dashboardHead struct {
	repo, mode, base string
	provider         *providerView
}

// dashboardRow and dashboardView are the closed history shape the page reads: a RunRecord with the
// live GitHub labels beside it, and the page around the rows.
type dashboardRow struct {
	RunRecord
	Branch   *string `json:"branch"`
	Workflow *string `json:"workflow"`
}

type dashboardView struct {
	Schema string         `json:"schema"`
	Repo   string         `json:"repo"`
	Mode   string         `json:"mode"`
	Rows   []dashboardRow `json:"rows"`
	Next   *string        `json:"next"`
}

var (
	dashboard, dashboardErr = dashboardBuild()

	dashboardPart      = regexp.MustCompile(`(?m)^[ \t]*` + dashboardToken + `(IF_GITHUB|ELSE|END)__\n`)
	dashboardOwnerPart = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	dashboardSource    = regexp.MustCompile(`^[^\s/<>"'&]+(/[^\s/<>"'&]+)+$`)
	dashboardWord      = regexp.MustCompile(`^[A-Za-z][A-Za-z ]{0,39}$`)
	dashboardRunKey    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	dashboardSourceID  = regexp.MustCompile(`\{([0-9a-f]{8})-[0-9a-f-]{27}\}`)
	dashboardXMLDecl   = regexp.MustCompile(`<\?xml[^>]*>`)
	dashboardTitle     = regexp.MustCompile(`<title>[^<]*</title>`)
	dashboardSize      = regexp.MustCompile(` width="\d+" height="\d+"`)
)

// Dashboard writes the hosted dashboard for one validated history page. data must encode to the
// same JSON the service returns from data.json. Any error is returned before a header or a byte is
// written, so the caller can still answer with its own failure.
func Dashboard(w http.ResponseWriter, data any) error {
	if dashboardErr != nil {
		return dashboardErr
	}
	head, island, err := dashboardPayload(data)
	if err != nil {
		return err
	}
	built := &dashboard.github
	if head.provider != nil {
		built = &dashboard.project
	}
	var page bytes.Buffer
	for _, s := range built.segments {
		switch s.token {
		case "":
			page.WriteString(s.text)
		case "DATA":
			page.WriteString(`<script type="application/json" id="stoop-data">`)
			page.Write(island)
			page.WriteString(`</script>`)
		default:
			page.WriteString(head.fill(s.token))
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", built.csp)
	w.WriteHeader(http.StatusOK)
	// The header is out, so a failed write (a reader who left) has no better answer than silence.
	_, _ = w.Write(page.Bytes())
	return nil
}

// fill is the text of one per-request token. A provider's words are lower case in a sentence, and the
// tokens that open one start with a capital, as the words then do.
func (h dashboardHead) fill(token string) string {
	switch token {
	case "REPO":
		return html.EscapeString(h.repo)
	case "MODE":
		return map[string]string{"public": "Public report", "private": "Private report"}[h.mode]
	case "MODEKEY":
		return h.mode
	case "BASE":
		return html.EscapeString(h.base)
	case "HOME":
		// A source with no address on the web is named in the heading, with no link that goes nowhere.
		if h.provider.Home == nil {
			return ""
		}
		return `<a class="repo-link" id="repo-link" href="` + html.EscapeString(*h.provider.Home) + `">Source repository</a>`
	case "SHORT":
		return html.EscapeString(dashboardShort(h.repo))
	case "HEADLINE":
		return dashboardHeadline(dashboardShort(h.repo))
	}
	word := map[string]string{"id": h.provider.ID, "name": h.provider.Name, "run": h.provider.Run, "runs": h.provider.Run + "s", "change": h.provider.Change}[strings.ToLower(token)]
	if token[0] >= 'A' && token[0] <= 'Z' {
		word = strings.ToUpper(word[:1]) + word[1:]
	}
	return html.EscapeString(word)
}

// dashboardShort is a source as the page names it. Bitbucket signs a repository's two IDs and not its
// name, so where the name is not known each ID is cut to its first block, as a run's is.
func dashboardShort(source string) string {
	return dashboardSourceID.ReplaceAllString(source, "{$1…}")
}

// dashboardHeadline sets a source as a heading that breaks between its parts. A part short enough to fit
// the narrowest screen is held whole, since a browser would otherwise break it at a hyphen.
func dashboardHeadline(source string) string {
	var out strings.Builder
	parts := strings.SplitAfter(source, "/")
	for i, part := range parts {
		if i > 0 {
			out.WriteString("<wbr>")
		}
		text := html.EscapeString(part)
		if utf8.RuneCountInString(part) <= 20 {
			text = `<span class="part">` + text + `</span>`
		}
		out.WriteString(text)
	}
	return out.String()
}

// The list comes from the authenticated query, not from the rows displayed on
// this page. Only the selected records contain command detail. Keep the server's
// typed summary intact and validate the same row contract as the detail route.
func dashboardPayload(data any) (dashboardHead, []byte, error) {
	var list *reportView
	switch v := data.(type) {
	case reportView:
		list = &v
	case *reportView:
		list = v
	case projectReport:
		return dashboardProjectReport(&v)
	case projectRunPage:
		return dashboardProjectRun(&v)
	}
	if list == nil {
		view, err := dashboardDecode(data)
		if err != nil {
			return dashboardHead{}, nil, err
		}
		island, err := json.Marshal(view)
		return dashboardRepoHead(view.Repo, view.Mode), island, err
	}
	if list.Schema != "stoop.hosted.history/2" || !dashboardRepoName(list.Repo) ||
		(list.Mode != "public" && list.Mode != "private") || list.Unlabeled < 0 || list.Rows == nil {
		return dashboardHead{}, nil, errors.New("dashboard: invalid report")
	}
	if err := dashboardListed(&list.Summary, list.Page, list.Pages, list.Offset, len(list.Rows)); err != nil {
		return dashboardHead{}, nil, err
	}
	for i := range list.Rows {
		row := &list.Rows[i]
		if row.Mode != list.Mode {
			return dashboardHead{}, nil, errors.New("dashboard: row mode differs from the page")
		}
		raw, err := json.Marshal(row.RunRecord)
		if err != nil {
			return dashboardHead{}, nil, err
		}
		if _, err := DecodeRun(raw); err != nil {
			return dashboardHead{}, nil, fmt.Errorf("dashboard: row %d: %w", i, err)
		}
	}
	island, err := json.Marshal(list)
	return dashboardRepoHead(list.Repo, list.Mode), island, err
}

func dashboardRepoHead(name, mode string) dashboardHead {
	owner, repo, _ := strings.Cut(name, "/")
	return dashboardHead{repo: name, mode: mode, base: reportPath(owner, repo, 0, 0)}
}

// dashboardListed checks that a report's totals add up and that it lists the rows its page should hold.
func dashboardListed(s *reportSummary, page, pages int, offset *int, rows int) error {
	t := &s.All
	start := (page - 1) * reportPageSize
	if offset != nil {
		// A saved cursor can fall partway through a page after new
		// publications. Do not repeat the rows before the bookmark.
		if *offset < start || *offset > min(start+reportPageSize, t.Runs) {
			return errors.New("dashboard: invalid bookmark")
		}
		start = *offset
	}
	if t.Runs < 0 || s.Kept < t.Runs || s.Last30.Runs > t.Runs ||
		t.Measured+t.UnpairedRuns+t.Left != t.Runs ||
		t.Without-t.With != t.Realized || t.Planner+t.Post != t.Realized ||
		t.Priced+t.Unpriced != t.Realized ||
		pages != max(1, (t.Runs+reportPageSize-1)/reportPageSize) ||
		page < 1 || page > pages || rows != min(page*reportPageSize, t.Runs)-start {
		return errors.New("dashboard: invalid aggregate or page")
	}
	return nil
}

func dashboardProjectReport(v *projectReport) (dashboardHead, []byte, error) {
	head, err := dashboardProjectHead(v.Schema == "stoop.project.history/2", v.Repo, v.Mode, &v.Provider)
	if err != nil {
		return head, nil, err
	}
	s := &v.Summary
	if v.Rows == nil || v.Unlabeled < 0 || s.BadgeSnapshot != nil || s.BadgeLive != nil || len(s.Workflows) != 0 || len(s.ByWorkflow) != 0 {
		return head, nil, errors.New("dashboard: invalid report")
	}
	if err := dashboardListed(s, v.Page, v.Pages, v.Offset, len(v.Rows)); err != nil {
		return head, nil, err
	}
	if !dashboardProjectTotals(&s.All) || !dashboardProjectTotals(&s.Last30) {
		return head, nil, errors.New("dashboard: invalid project totals")
	}
	for _, day := range s.Days {
		if !dashboardProjectTotals(&day.Totals) {
			return head, nil, errors.New("dashboard: invalid project totals")
		}
	}
	for i := range v.Rows {
		if err := dashboardProjectRow(&v.Rows[i], v.Mode); err != nil {
			return head, nil, fmt.Errorf("dashboard: row %d: %w", i, err)
		}
	}
	island, err := json.Marshal(v)
	return head, island, err
}

func dashboardProjectRun(v *projectRunPage) (dashboardHead, []byte, error) {
	head, err := dashboardProjectHead(v.Schema == "stoop.project.run/1", v.Repo, v.Mode, &v.Provider)
	if err != nil {
		return head, nil, err
	}
	// The run's own page is where its commands are, so it never points to another one for them.
	if len(v.Rows) != 1 || v.Next != nil || v.Rows[0].Detail == "page" {
		return head, nil, errors.New("dashboard: a run page holds one run")
	}
	if err := dashboardProjectRow(&v.Rows[0], v.Mode); err != nil {
		return head, nil, fmt.Errorf("dashboard: %w", err)
	}
	island, err := json.Marshal(v)
	return head, island, err
}

func dashboardProjectHead(schema bool, repo, mode string, p *providerView) (dashboardHead, error) {
	links := dashboardLink(p.Home) && dashboardLink(p.Changes) && dashboardLink(p.Commits)
	if !schema || len(repo) > 1024 || !dashboardSource.MatchString(repo) || (mode != "public" && mode != "private") ||
		!oneOf(p.ID, "gitlab", "circleci", "buildkite", "bitbucket") || !oneOf(p.Mark, "#", "!") ||
		!dashboardWord.MatchString(p.Name) || !dashboardWord.MatchString(p.Run) || !dashboardWord.MatchString(p.Change) ||
		!strings.HasPrefix(p.Path, "/-/"+p.ID+"/") || !dashboardSource.MatchString(p.Path[1:]) ||
		(p.SignIn != "" && (!strings.HasPrefix(p.SignIn, "/") || strings.HasPrefix(p.SignIn, "//"))) || !links {
		return dashboardHead{}, errors.New("dashboard: invalid project")
	}
	return dashboardHead{repo: repo, mode: mode, base: p.Path, provider: p}, nil
}

// dashboardLink accepts an absent link, or an address on the web.
func dashboardLink(link *string) bool {
	if link == nil {
		return true
	}
	u, err := url.Parse(*link)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && strings.HasPrefix(*link, "https://")
}

// Nothing outside GitHub has a planner, a runner size or a published rate, and what the jobs reported
// themselves is in every total.
func dashboardProjectTotals(t *reportTotals) bool {
	return t.Shared != nil && t.NetMS != nil && *t.Shared >= 0 && *t.Shared <= t.Skipped && *t.NetMS >= 0 &&
		t.Planner == 0 && t.Projected == 0 && t.Outcomes.NotLaunched == 0 && t.Dark == 0 && t.JobsRecorded == t.Runs &&
		t.Overage == nil && len(t.Classes) == 0 && t.LegacyPricedMS == 0 && t.LegacyUSDMicros == 0 &&
		(t.Priced > 0 || t.USD == 0) && t.USD <= t.Priced*dashboardMaxRate
}

func dashboardProjectRow(row *projectRow, mode string) error {
	if row.Mode != mode {
		return errors.New("row mode differs from the page")
	}
	listed := row.Detail == "all" || row.Detail == "some"
	if !dashboardRunKey.MatchString(row.Key) || !dashboardLink(row.URL) || listed != (row.Commands != nil) ||
		(row.Detail == "all" && int64(len(row.Commands)) != row.Totals.Commands) || row.Breakdown == nil {
		return errors.New("invalid project row")
	}
	return validateProjectRow(row)
}

// dashboardDecode re-reads data through its JSON form and accepts only the closed history shape:
// exactly its five keys, at most 100 rows that each pass DecodeRun with the page's own mode, labels
// that are strings or null, and a printable cursor.
func dashboardDecode(data any) (dashboardView, error) {
	var view dashboardView
	raw, err := json.Marshal(data)
	if err != nil {
		return view, fmt.Errorf("dashboard: %w", err)
	}
	top, err := dashboardObject(raw, "schema", "repo", "mode", "rows", "next")
	if err != nil {
		return view, fmt.Errorf("dashboard: history: %w", err)
	}
	if err := dashboardString(top["schema"], &view.Schema); err != nil || view.Schema != dashboardSchema {
		return view, errors.New("dashboard: history: wrong schema")
	}
	if err := dashboardString(top["repo"], &view.Repo); err != nil || !dashboardRepoName(view.Repo) {
		return view, errors.New("dashboard: history: invalid repository")
	}
	if err := dashboardString(top["mode"], &view.Mode); err != nil || (view.Mode != "public" && view.Mode != "private") {
		return view, errors.New("dashboard: history: invalid mode")
	}
	if next := bytes.TrimSpace(top["next"]); !bytes.Equal(next, []byte("null")) {
		var cursor string
		if err := dashboardString(next, &cursor); err != nil || !dashboardCursor(cursor) {
			return view, errors.New("dashboard: history: invalid cursor")
		}
		view.Next = &cursor
	}
	var rows []json.RawMessage
	if r := bytes.TrimSpace(top["rows"]); len(r) == 0 || r[0] != '[' || json.Unmarshal(r, &rows) != nil {
		return view, errors.New("dashboard: history: rows must be an array")
	}
	if len(rows) > dashboardMaxRows {
		return view, fmt.Errorf("dashboard: history: more than %d rows", dashboardMaxRows)
	}
	view.Rows = make([]dashboardRow, 0, len(rows))
	for i, rawRow := range rows {
		row, err := dashboardDecodeRow(rawRow, view.Mode)
		if err != nil {
			return view, fmt.Errorf("dashboard: row %d: %w", i, err)
		}
		view.Rows = append(view.Rows, row)
	}
	return view, nil
}

func dashboardDecodeRow(raw json.RawMessage, mode string) (dashboardRow, error) {
	var row dashboardRow
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := parseValue(decoder)
	if err != nil {
		return row, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return row, errors.New("trailing JSON")
	}
	fields, ok := value.(map[string]interface{})
	if !ok {
		return row, errors.New("not an object")
	}
	for _, label := range []struct {
		name string
		to   **string
	}{{"branch", &row.Branch}, {"workflow", &row.Workflow}} {
		value, ok := fields[label.name]
		if !ok {
			return row, fmt.Errorf("missing %s", label.name)
		}
		if value != nil {
			s, ok := value.(string)
			if !ok {
				return row, fmt.Errorf("%s must be a string or null", label.name)
			}
			*label.to = &s
		}
		delete(fields, label.name)
	}
	rest, err := json.Marshal(fields)
	if err != nil {
		return row, err
	}
	rec, err := DecodeRun(rest)
	if err != nil {
		return row, err
	}
	if rec.Mode != mode {
		return row, errors.New("record mode differs from the page's")
	}
	row.RunRecord = rec
	return row, nil
}

// dashboardObject parses one JSON object holding exactly the named keys.
func dashboardObject(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	if r := bytes.TrimSpace(raw); len(r) == 0 || r[0] != '{' || json.Unmarshal(r, &out) != nil {
		return nil, errors.New("not an object")
	}
	if len(out) != len(keys) {
		return nil, errors.New("unexpected keys")
	}
	for _, k := range keys {
		if _, ok := out[k]; !ok {
			return nil, fmt.Errorf("missing %s", k)
		}
	}
	return out, nil
}

func dashboardString(raw json.RawMessage, to *string) error {
	if r := bytes.TrimSpace(raw); len(r) == 0 || r[0] != '"' {
		return errors.New("not a string")
	}
	return json.Unmarshal(raw, to)
}

func dashboardRepoName(name string) bool {
	owner, repo, ok := strings.Cut(name, "/")
	if !ok {
		return false
	}
	for _, part := range []string{owner, repo} {
		if !dashboardOwnerPart.MatchString(part) || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func dashboardCursor(s string) bool {
	if s == "" || len(s) > dashboardMaxNext {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// dashboardBuild fills the page's fixed tokens once: the stylesheet and script, the tab icon, the
// inlined lockup, and the fog plate. The tokens left are filled per request: REPO, MODE, MODEKEY, BASE
// and DATA, and on a project's page its HOME, its name as SHORT and HEADLINE, and the provider's own words.
func dashboardBuild() (dashboardPages, error) {
	var pages dashboardPages
	read := func(name string) (string, error) {
		b, err := dashboardFiles.ReadFile(name)
		return string(b), err
	}
	template, err := read("dashboard.html")
	if err != nil {
		return pages, err
	}
	css, err := read("dashboard.css")
	if err != nil {
		return pages, err
	}
	js, err := read("dashboard.js")
	if err != nil {
		return pages, err
	}
	logo, err := read("dashboard-logo.svg")
	if err != nil {
		return pages, err
	}
	fog, err := dashboardFiles.ReadFile("dashboard-fog.webp")
	if err != nil {
		return pages, err
	}
	if strings.Contains(strings.ToLower(css), "</style") {
		return pages, errors.New("dashboard: stylesheet closes its own element")
	}
	if lower := strings.ToLower(js); strings.Contains(lower, "</script") || strings.Contains(lower, "<!--") {
		return pages, errors.New("dashboard: script could end its own element")
	}
	fixed := map[string]string{
		"STYLE":  css,
		"SCRIPT": js,
		"ICON":   reportentry.IconData(),
		"LOGO":   dashboardInlineLogo(logo),
		"FOG":    base64.StdEncoding.EncodeToString(fog),
	}
	csp := "default-src 'none'; " +
		"script-src '" + dashboardHash(js) + "'; " +
		"style-src '" + dashboardHash(css) + "'; " +
		"img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; " +
		"require-trusted-types-for 'script'; trusted-types 'none'"
	repository := []string{"REPO", "MODE", "MODEKEY", "BASE", "DATA"}
	project := append([]string{"HOME", "SHORT", "HEADLINE", "id", "name", "run", "Run", "runs", "Runs", "change", "Change"}, repository...)
	for _, side := range []struct {
		page   *dashboardPage
		github bool
		tokens []string
	}{{&pages.github, true, repository}, {&pages.project, false, project}} {
		text, err := dashboardSide(template, side.github)
		if err != nil {
			return pages, err
		}
		if *side.page, err = dashboardAssemble(text, fixed, side.tokens); err != nil {
			return pages, err
		}
		side.page.csp = csp
	}
	return pages, nil
}

// dashboardSide keeps the parts of the template that one kind of report shows. A part opens with
// IF_GITHUB, may turn to the project's own at ELSE, and closes at END. Each marker has a line to itself,
// which goes with it.
func dashboardSide(template string, github bool) (string, error) {
	var out strings.Builder
	open, turned, keep, at := false, false, true, 0
	for _, loc := range dashboardPart.FindAllStringSubmatchIndex(template, -1) {
		if keep {
			out.WriteString(template[at:loc[0]])
		}
		at = loc[1]
		marker := template[loc[2]:loc[3]]
		if (marker == "IF_GITHUB") == open || (marker == "ELSE" && turned) {
			return "", fmt.Errorf("dashboard: %s out of place", marker)
		}
		switch marker {
		case "IF_GITHUB":
			open, keep = true, github
		case "ELSE":
			turned, keep = true, !github
		case "END":
			open, turned, keep = false, false, true
		}
	}
	if open {
		return "", errors.New("dashboard: a part of the template has no end")
	}
	out.WriteString(template[at:])
	return out.String(), nil
}

func dashboardAssemble(template string, fixed map[string]string, perRequest []string) (dashboardPage, error) {
	used := map[string]int{}
	var page dashboardPage
	var literal strings.Builder
	for {
		at := strings.Index(template, dashboardToken)
		if at < 0 {
			literal.WriteString(template)
			break
		}
		literal.WriteString(template[:at])
		rest := template[at+len(dashboardToken):]
		end := strings.Index(rest, "__")
		if end < 0 {
			return dashboardPage{}, errors.New("dashboard: unclosed token")
		}
		name := rest[:end]
		used[name]++
		value, isFixed := fixed[name]
		switch {
		case isFixed:
			literal.WriteString(value)
		case oneOf(name, perRequest...):
			page.segments = append(page.segments, dashboardSegment{text: literal.String()}, dashboardSegment{token: name})
			literal.Reset()
		default:
			return dashboardPage{}, fmt.Errorf("dashboard: unknown token %s", name)
		}
		template = rest[end+2:]
	}
	page.segments = append(page.segments, dashboardSegment{text: literal.String()})
	for _, once := range []string{"STYLE", "SCRIPT", "ICON", "DATA", "FOG"} {
		if used[once] != 1 {
			return dashboardPage{}, fmt.Errorf("dashboard: token %s used %d times", once, used[once])
		}
	}
	return page, nil
}

// dashboardInlineLogo makes the brand lockup inline-safe the way site/build.mjs does: no XML
// declaration, title or fixed size, hidden from assistive technology (the link carries the name),
// and its black ink following the theme.
func dashboardInlineLogo(svg string) string {
	once := func(re *regexp.Regexp, s, with string) string {
		if loc := re.FindStringIndex(s); loc != nil {
			return s[:loc[0]] + with + s[loc[1]:]
		}
		return s
	}
	svg = once(dashboardXMLDecl, svg, "")
	svg = once(dashboardTitle, svg, "")
	svg = once(dashboardSize, svg, "")
	svg = strings.Replace(svg, `role="img" aria-label="stoop"`, `aria-hidden="true" focusable="false"`, 1)
	svg = strings.ReplaceAll(svg, `<path fill="#15181c"`, `<path class="ink"`)
	return strings.TrimSpace(svg)
}

func dashboardHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}
