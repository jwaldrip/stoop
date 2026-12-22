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
	"regexp"
	"strings"

	"github.com/jwaldrip/stoop/collector/internal/reportentry"
)

// The hosted dashboard is one HTML page assembled from embedded files. Its style and script are
// inlined and pinned by hash in the page's own Content-Security-Policy. The JSON island contains
// either one attempt or a server-computed summary and the requested page of attempts.

//go:embed dashboard.html dashboard.css dashboard.js dashboard-logo.svg dashboard-fog.webp
var dashboardFiles embed.FS

const (
	dashboardSchema  = "stoop.hosted.history/1"
	dashboardMaxRows = 100
	dashboardMaxNext = 1024
	dashboardToken   = "__DASHBOARD_"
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

	dashboardOwnerPart = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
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
	view, island, err := dashboardPayload(data)
	if err != nil {
		return err
	}
	var page bytes.Buffer
	for _, s := range dashboard.segments {
		switch s.token {
		case "":
			page.WriteString(s.text)
		case "REPO":
			page.WriteString(html.EscapeString(view.Repo))
		case "MODE":
			page.WriteString(map[string]string{"public": "Public report", "private": "Private report"}[view.Mode])
		case "MODEKEY":
			page.WriteString(view.Mode)
		case "BASE":
			owner, repo, _ := strings.Cut(view.Repo, "/")
			page.WriteString(html.EscapeString(reportPath(owner, repo, 0, 0)))
		case "DATA":
			page.WriteString(`<script type="application/json" id="stoop-data">`)
			page.Write(island)
			page.WriteString(`</script>`)
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", dashboard.csp)
	w.WriteHeader(http.StatusOK)
	// The header is out, so a failed write (a reader who left) has no better answer than silence.
	_, _ = w.Write(page.Bytes())
	return nil
}

// The list comes from the authenticated query, not from the rows displayed on
// this page. Only the selected records contain command detail. Keep the server's
// typed summary intact and validate the same row contract as the detail route.
func dashboardPayload(data any) (dashboardView, []byte, error) {
	var meta dashboardView
	var list *reportView
	switch v := data.(type) {
	case reportView:
		list = &v
	case *reportView:
		list = v
	}
	if list == nil {
		view, err := dashboardDecode(data)
		if err != nil {
			return meta, nil, err
		}
		island, err := json.Marshal(view)
		return view, island, err
	}
	s := &list.Summary
	t := &s.All
	start := (list.Page - 1) * reportPageSize
	if list.Offset != nil {
		// A saved cursor can fall partway through a page after new
		// publications. Do not repeat the rows before the bookmark.
		if *list.Offset < start || *list.Offset > min(start+reportPageSize, t.Runs) {
			return meta, nil, errors.New("dashboard: invalid bookmark")
		}
		start = *list.Offset
	}
	if list.Schema != "stoop.hosted.history/2" || !dashboardRepoName(list.Repo) ||
		(list.Mode != "public" && list.Mode != "private") || list.Unlabeled < 0 ||
		t.Runs < 0 || s.Kept < t.Runs || s.Last30.Runs > t.Runs ||
		t.Measured+t.UnpairedRuns+t.Left != t.Runs ||
		t.Without-t.With != t.Realized || t.Planner+t.Post != t.Realized ||
		t.Priced+t.Unpriced != t.Realized ||
		list.Pages != max(1, (t.Runs+reportPageSize-1)/reportPageSize) ||
		list.Page < 1 || list.Page > list.Pages || list.Rows == nil ||
		len(list.Rows) != min(list.Page*reportPageSize, t.Runs)-start {
		return meta, nil, errors.New("dashboard: invalid aggregate or page")
	}
	for i := range list.Rows {
		row := &list.Rows[i]
		if row.Mode != list.Mode {
			return meta, nil, errors.New("dashboard: row mode differs from the page")
		}
		raw, err := json.Marshal(row.RunRecord)
		if err != nil {
			return meta, nil, err
		}
		if _, err := DecodeRun(raw); err != nil {
			return meta, nil, fmt.Errorf("dashboard: row %d: %w", i, err)
		}
	}
	meta.Repo, meta.Mode = list.Repo, list.Mode
	island, err := json.Marshal(list)
	return meta, island, err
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
// inlined lockup, and the fog plate. The tokens left are the per-request REPO, MODE, MODEKEY, BASE
// and DATA.
func dashboardBuild() (dashboardPage, error) {
	read := func(name string) (string, error) {
		b, err := dashboardFiles.ReadFile(name)
		return string(b), err
	}
	template, err := read("dashboard.html")
	if err != nil {
		return dashboardPage{}, err
	}
	css, err := read("dashboard.css")
	if err != nil {
		return dashboardPage{}, err
	}
	js, err := read("dashboard.js")
	if err != nil {
		return dashboardPage{}, err
	}
	logo, err := read("dashboard-logo.svg")
	if err != nil {
		return dashboardPage{}, err
	}
	fog, err := dashboardFiles.ReadFile("dashboard-fog.webp")
	if err != nil {
		return dashboardPage{}, err
	}
	if strings.Contains(strings.ToLower(css), "</style") {
		return dashboardPage{}, errors.New("dashboard: stylesheet closes its own element")
	}
	if lower := strings.ToLower(js); strings.Contains(lower, "</script") || strings.Contains(lower, "<!--") {
		return dashboardPage{}, errors.New("dashboard: script could end its own element")
	}
	fixed := map[string]string{
		"STYLE":  css,
		"SCRIPT": js,
		"ICON":   reportentry.IconData(),
		"LOGO":   dashboardInlineLogo(logo),
		"FOG":    base64.StdEncoding.EncodeToString(fog),
	}
	perRequest := map[string]bool{"REPO": true, "MODE": true, "MODEKEY": true, "BASE": true, "DATA": true}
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
		case perRequest[name]:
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
	page.csp = "default-src 'none'; " +
		"script-src '" + dashboardHash(js) + "'; " +
		"style-src '" + dashboardHash(css) + "'; " +
		"img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; " +
		"require-trusted-types-for 'script'; trusted-types 'none'"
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
