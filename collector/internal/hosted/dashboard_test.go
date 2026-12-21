package hosted

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every fixture here is invented: no real organisation, repository, run or commit.

func dashboardTestRecord(id int64, mode string) RunRecord {
	return RunRecord{
		V: 1, Mode: mode,
		Run: Run{
			ID: id, Attempt: 1, WorkflowID: 11, HeadSHA: strings.Repeat("ab", 20), Event: "pull_request", RefKind: "pull_request",
			PRNumber: new(int64(7)), StartedAt: 1793750400, UpdatedAt: 1793751000, Conclusion: "success",
		},
		Totals: Totals{
			Jobs: 3, Tracked: 2, Partial: 1, Commands: 10, Skipped: 6, Ran: 3, ExitedEarly: 1, Failed: 1,
			CommandMS: 90000, LookupMS: 1200, RunnerMS: 400000,
		},
		Savings: Savings{RealizedMS: 150000, PlannerMS: 50000, PostLaunchMS: 100000, ProjectedMS: 30000, OverlapCommands: 1, Unknown: 2},
	}
}

// dashboardTestHistory builds the value the service hands the presenter, which always carries a
// rows array, never null.
func dashboardTestHistory(rows ...historyRow) historyData {
	return historyData{Schema: "stoop.hosted.history/1", Repo: "example/widgets", Mode: "public", Rows: append([]historyRow{}, rows...), Next: new("cursor-2")}
}

// dashboardWatch records whether a handler touched the response at all.
type dashboardWatch struct {
	header http.Header
	wrote  bool
}

func (w *dashboardWatch) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}
	return w.header
}
func (w *dashboardWatch) Write(b []byte) (int, error) { w.wrote = true; return len(b), nil }
func (w *dashboardWatch) WriteHeader(int)             { w.wrote = true }

func dashboardRender(t *testing.T, data any) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := Dashboard(rec, data); err != nil {
		t.Fatalf("Dashboard: %v", err)
	}
	return rec, rec.Body.String()
}

// The element bodies the CSP pins: the one <style> and the one executable <script>.
func dashboardInline(t *testing.T, page string) (style, script, island string) {
	t.Helper()
	styles := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindAllStringSubmatch(page, -1)
	scripts := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(page, -1)
	islands := regexp.MustCompile(`(?s)<script type="application/json" id="stoop-data">(.*?)</script>`).FindAllStringSubmatch(page, -1)
	if len(styles) != 1 || len(scripts) != 1 || len(islands) != 1 {
		t.Fatalf("want one style, one script and one data island, got %d, %d and %d", len(styles), len(scripts), len(islands))
	}
	if n := strings.Count(page, "<script"); n != 2 {
		t.Fatalf("page has %d script elements, want 2", n)
	}
	return styles[0][1], scripts[0][1], islands[0][1]
}

func dashboardSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestDashboardServesItsOwnPinnedPage(t *testing.T) {
	data := dashboardTestHistory(historyRow{RunRecord: dashboardTestRecord(9001, "public"), Branch: new("feature/widgets"), Workflow: new("CI")})
	rec, page := dashboardRender(t, data)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	style, script, island := dashboardInline(t, page)
	want := map[string]string{
		"Content-Type":               "text/html; charset=utf-8",
		"Cache-Control":              "no-store",
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "no-referrer",
		"X-Frame-Options":            "DENY",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Content-Security-Policy": "default-src 'none'; script-src '" + dashboardSHA(script) + "'; style-src '" + dashboardSHA(style) +
			"'; img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; " +
			"require-trusted-types-for 'script'; trusted-types 'none'",
	}
	for name, value := range want {
		if got := rec.Header().Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
	css, _ := dashboardFiles.ReadFile("dashboard.css")
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	if style != string(css) || script != string(js) {
		t.Fatal("the inline style and script are not the embedded files byte for byte")
	}
	if strings.Contains(page, dashboardToken) {
		t.Fatal("a token was left in the page")
	}
	for _, s := range []string{
		"<title>example/widgets · stoop reports</title>", `<h1 id="title">example/widgets</h1>`, `<body data-mode="public">`,
		`<span class="mode">Public report</span>`, `href="https://github.com/example/widgets"`, `<path class="ink"`,
	} {
		if !strings.Contains(page, s) {
			t.Errorf("page lacks %s", s)
		}
	}
	fog, _ := dashboardFiles.ReadFile("dashboard-fog.webp")
	if !strings.Contains(page, `src="data:image/webp;base64,`+base64.StdEncoding.EncodeToString(fog)+`"`) {
		t.Error("the fog plate is not inlined")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(island), &got); err != nil {
		t.Fatalf("data island: %v", err)
	}
	wantIsland, _ := json.Marshal(data)
	var wantMap map[string]any
	_ = json.Unmarshal(wantIsland, &wantMap)
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(wantMap)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("data island differs from the history:\n got %s\nwant %s", gotJSON, wantJSON)
	}
}

func TestDashboardKeepsLabelsInert(t *testing.T) {
	hostile := "</script><script>window.__pwned=1</script><!-- \u2028 & <b>"
	data := dashboardTestHistory(historyRow{RunRecord: dashboardTestRecord(9001, "public"), Branch: new(hostile), Workflow: new(hostile)})
	_, page := dashboardRender(t, data)
	_, _, island := dashboardInline(t, page)
	if strings.ContainsAny(island, "<>&\u2028\u2029") {
		t.Fatalf("data island carries raw markup characters: %q", island)
	}
	var got struct {
		Rows []struct {
			Branch   string `json:"branch"`
			Workflow string `json:"workflow"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(island), &got); err != nil || len(got.Rows) != 1 || got.Rows[0].Branch != hostile || got.Rows[0].Workflow != hostile {
		t.Fatalf("labels did not survive as text: %+v %v", got, err)
	}
}

func TestDashboardRendersTheServiceHistoryAndRunPages(t *testing.T) {
	empty := dashboardTestHistory()
	empty.Next = nil
	_, page := dashboardRender(t, empty)
	if _, _, island := dashboardInline(t, page); !strings.Contains(island, `"rows":[]`) || !strings.Contains(island, `"next":null`) {
		t.Fatalf("an empty history must stay an empty array with a null cursor: %s", island)
	}
	private := dashboardTestRecord(9002, "private")
	private.Commands = []Command{}
	run := historyData{Schema: "stoop.hosted.history/1", Repo: "example/widgets", Mode: "private", Rows: []historyRow{{RunRecord: private}}}
	_, page = dashboardRender(t, run)
	_, _, island := dashboardInline(t, page)
	for _, s := range []string{`"mode":"private"`, `"commands":[]`, `"branch":null`, `"workflow":null`} {
		if !strings.Contains(island, s) {
			t.Errorf("run page island lacks %s: %s", s, island)
		}
	}
	if !strings.Contains(page, `<span class="mode">Private report</span>`) || !strings.Contains(page, `<body data-mode="private">`) {
		t.Error("private page is not labelled private")
	}
}

// The page's own links (the breadcrumb, the way back from a run page and the no-script JSON) take
// the repository's canonical path, with the /github prefix only for an owner the service reserves.
func TestDashboardLinksUseTheCanonicalPath(t *testing.T) {
	for repo, base := range map[string]string{
		"example/widgets": "/example/widgets",
		"github/widgets":  "/github/github/widgets",
		"Auth/widgets":    "/github/Auth/widgets",
		"v1/widgets":      "/github/v1/widgets",
		"authors/widgets": "/authors/widgets",
	} {
		data := dashboardTestHistory(historyRow{RunRecord: dashboardTestRecord(9001, "public")})
		data.Repo = repo
		_, page := dashboardRender(t, data)
		for _, s := range []string{
			`<a href="` + base + `" id="crumb-repo">` + repo + `</a>`,
			`<a class="back" id="back" href="` + base + `" hidden>All runs</a>`,
			`<a href="` + base + `/data.json">JSON</a>`,
		} {
			if !strings.Contains(page, s) {
				t.Errorf("%s: page lacks %s", repo, s)
			}
		}
		if base[:8] != "/github/" && strings.Contains(page, `"/github/`) {
			t.Errorf("%s: a link takes the /github prefix the owner does not need", repo)
		}
	}
}

// Every refusal happens before a header or a byte goes out, so the service can still answer.
func TestDashboardRefusesWithoutWriting(t *testing.T) {
	good, _ := json.Marshal(dashboardTestHistory(historyRow{RunRecord: dashboardTestRecord(9001, "public"), Branch: new("main"), Workflow: nil}))
	fresh := func() map[string]any {
		d := json.NewDecoder(bytes.NewReader(good))
		d.UseNumber()
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	row := func(m map[string]any) map[string]any { return m["rows"].([]any)[0].(map[string]any) }
	cases := map[string]func(map[string]any) any{
		"extra key":              func(m map[string]any) any { m["total"] = 1; return m },
		"missing cursor":         func(m map[string]any) any { delete(m, "next"); return m },
		"wrong schema":           func(m map[string]any) any { m["schema"] = "stoop.hosted.history/2"; return m },
		"null schema":            func(m map[string]any) any { m["schema"] = nil; return m },
		"nested repository":      func(m map[string]any) any { m["repo"] = "example/widgets/extra"; return m },
		"dot repository":         func(m map[string]any) any { m["repo"] = "example/.."; return m },
		"spaced owner":           func(m map[string]any) any { m["repo"] = "ex ample/widgets"; return m },
		"marked-up repository":   func(m map[string]any) any { m["repo"] = "example/<b>"; return m },
		"internal mode":          func(m map[string]any) any { m["mode"] = "internal"; return m },
		"null rows":              func(m map[string]any) any { m["rows"] = nil; return m },
		"object rows":            func(m map[string]any) any { m["rows"] = map[string]any{}; return m },
		"empty cursor":           func(m map[string]any) any { m["next"] = ""; return m },
		"cursor with a space":    func(m map[string]any) any { m["next"] = "a b"; return m },
		"cursor too long":        func(m map[string]any) any { m["next"] = strings.Repeat("a", 1025); return m },
		"numeric cursor":         func(m map[string]any) any { m["next"] = 7; return m },
		"missing branch":         func(m map[string]any) any { delete(row(m), "branch"); return m },
		"numeric branch":         func(m map[string]any) any { row(m)["branch"] = 3; return m },
		"object workflow":        func(m map[string]any) any { row(m)["workflow"] = map[string]any{}; return m },
		"unknown row field":      func(m map[string]any) any { row(m)["job_names"] = []any{"build"}; return m },
		"row of another mode":    func(m map[string]any) any { row(m)["mode"] = "private"; return m },
		"no exited_early count":  func(m map[string]any) any { delete(row(m)["totals"].(map[string]any), "exited_early"); return m },
		"counts beyond commands": func(m map[string]any) any { row(m)["totals"].(map[string]any)["exited_early"] = 2; return m },
		"uppercase commit": func(m map[string]any) any {
			row(m)["run"].(map[string]any)["head_sha"] = strings.Repeat("AB", 20)
			return m
		},
		"free-text event":         func(m map[string]any) any { row(m)["run"].(map[string]any)["event"] = "push to main"; return m },
		"realized beyond its sum": func(m map[string]any) any { row(m)["savings"].(map[string]any)["realized_ms"] = 150001; return m },
		"too many rows": func(m map[string]any) any {
			rows := make([]any, 101)
			for i := range rows {
				rows[i] = row(fresh())
			}
			m["rows"] = rows
			return m
		},
		"not an object": func(map[string]any) any { return "history" },
		"not encodable": func(map[string]any) any { return make(chan int) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			w := &dashboardWatch{}
			if err := Dashboard(w, mutate(fresh())); err == nil {
				t.Fatal("accepted")
			}
			if w.wrote || len(w.header) != 0 {
				t.Fatalf("wrote before refusing: headers %v", w.header)
			}
		})
	}
	// The unmutated document is accepted, so each refusal above is the mutation's doing.
	w := &dashboardWatch{}
	if err := Dashboard(w, fresh()); err != nil || !w.wrote {
		t.Fatalf("the unmutated history was refused: %v", err)
	}
}

// Under the page's CSP nothing inline may carry script or style outside the two pinned elements, and
// the script builds nodes rather than markup.
func TestDashboardSourcesStayInsideTheirPolicy(t *testing.T) {
	page, _ := dashboardFiles.ReadFile("dashboard.html")
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	css, _ := dashboardFiles.ReadFile("dashboard.css")
	if m := regexp.MustCompile(`(?i)\son[a-z]+\s*=|\sstyle\s*=|javascript:|<link|<iframe|<object|<embed|<base`).Find(page); m != nil {
		t.Fatalf("template carries %q", m)
	}
	for _, banned := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute(\"style\"",
		"localStorage", "sessionStorage", "indexedDB", "document.cookie", "setTimeout(\"", "import(",
	} {
		if bytes.Contains(js, []byte(banned)) {
			t.Errorf("script uses %s", banned)
		}
	}
	for _, url := range regexp.MustCompile(`https?://[^\s"'`+"`"+`]*`).FindAll(js, -1) {
		if !bytes.HasPrefix(url, []byte("https://github.com/")) && string(url) != "http://www.w3.org/2000/svg" {
			t.Errorf("script names an outside address %s", url)
		}
	}
	if regexp.MustCompile(`(?i)@import|url\(|@font-face`).Match(css) {
		t.Error("stylesheet would load something")
	}
}

// The page loads older pages on its own, which is bounded by what its script can do at all: history
// comes only through the one request helper, nothing waits and tries again, and nothing navigates, so a
// refused or limited request stops the loading and only the reader's own button asks again. Go cannot run
// the script, so these pin its source; site/test/hosted-dashboard.browser.test.mjs drives the same rules
// in a browser, with a refused cursor, a 429, a lost sign-in and the page cap.
func TestDashboardLoadsOlderPagesOnlyWithinItsBounds(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	src := string(js)
	if !strings.Contains(src, "const AUTO_PAGES = 25;") {
		t.Error("loading older pages on its own is not capped at 25 pages")
	}
	for _, banned := range []string{"setTimeout(", "setInterval(", "location.assign", "location.replace", "location.href", "window.location", "document.location", "window.open("} {
		if strings.Contains(src, banned) {
			t.Errorf("script uses %s: loading must not retry by itself or send the reader anywhere", banned)
		}
	}
	// One request for history pages (fetchPage, behind loadOlder and reloadNewest) and one for signing out.
	if n := strings.Count(src, "await fetch("); n != 2 {
		t.Errorf("script has %d fetch calls, want 2: another would be a request path that skips the loading rules", n)
	}
}

// Every total says which rows it covers, and the facts it states live in more than one place: the page's
// own words must name the same numbers as the constants that make them true.
func TestDashboardStatesWhatItsTotalsCover(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	page, _ := dashboardFiles.ReadFile("dashboard.html")
	src, doc := string(js), string(page)
	for _, want := range []string{
		"all branches and workflows.", "loaded to the oldest page; attempts published since this page opened may not be included.",
		"partial: older attempts not loaded.", "Saved, gross", "Last ${WINDOW_DAYS} UTC days", "is a different measurement",
		"not measured, as no command in the", "no command with both timings and ",
		"no command in view has both timings", "no command in this attempt has both timings",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("script no longer says %q", want)
		}
	}
	// A run with no paired command is not measured, and the notes say it shows that instead of 0 s.
	if !strings.Contains(doc, "is not measured, and shows Not measured instead of 0 s") {
		t.Error("the page's notes do not say a run with no paired command is not measured")
	}
	pages := regexp.MustCompile(`const AUTO_PAGES = ([0-9]+);`).FindStringSubmatch(src)
	days := regexp.MustCompile(`const WINDOW_DAYS = ([0-9]+);`).FindStringSubmatch(src)
	if pages == nil || days == nil {
		t.Fatal("script does not name AUTO_PAGES and WINDOW_DAYS")
	}
	if !strings.Contains(doc, "after "+pages[1]+" older pages") {
		t.Errorf("the page's notes do not say it stops after %s older pages", pages[1])
	}
	if !strings.Contains(doc, "<dt>Last "+days[1]+" UTC days</dt>") {
		t.Errorf("the page's notes do not describe the last %s UTC days", days[1])
	}
}

// Reaching the oldest page is not a promise that every attempt is loaded. Each history page is read on its
// own, after the last sort key of the one before it, and an attempt published while the pages load (or after
// the first page was drawn) can be in none of them, so a null cursor ends the list without ending the doubt.
// Nothing the page says may call the totals complete or claim every attempt, and the caveat stays beside the
// claim it limits, in the script's statements and in the notes.
func TestDashboardNeverClaimsEveryAttemptIsLoaded(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	page, _ := dashboardFiles.ReadFile("dashboard.html")
	claim := regexp.MustCompile(`(?i)every attempt the report keeps|Coverage: complete|complete, every|holds every attempt|until it holds every|is every attempt|says whether that is every`)
	for name, b := range map[string][]byte{"dashboard.js": js, "dashboard.html": page} {
		if m := claim.Find(b); m != nil {
			t.Errorf("%s still claims completeness: %q", name, m)
		}
	}
	if n := strings.Count(strings.ToLower(string(js)), "attempts published since this page opened may not be included"); n != 2 {
		t.Errorf("script states the caveat %d times, want 2 (the coverage statement and the loading note)", n)
	}
	if !strings.Contains(string(page), "may be missing even when the oldest page was reached") {
		t.Error("the page's notes do not say an attempt can be missing after the oldest page was reached")
	}
}

// A long workflow name or branch search is named in the headline, in the statement above every block of
// totals and in the last 30 days line, and the band that holds the headline clips what overflows it. Each of
// them wraps anywhere, as the filter strip does, so no value can force a sideways scroll or be cut off.
func TestDashboardWrapsWhatTheFiltersName(t *testing.T) {
	css, _ := dashboardFiles.ReadFile("dashboard.css")
	bare := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(css), "")
	rule := regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	wraps := regexp.MustCompile(`overflow-wrap:\s*anywhere`)
	for _, class := range []string{".scope", ".covers", ".window", ".filtered p"} {
		found := false
		for _, r := range rule.FindAllStringSubmatch(bare, -1) {
			for _, selector := range strings.Split(r[1], ",") {
				if strings.TrimSpace(selector) == class && wraps.MatchString(r[2]) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("no rule gives %s overflow-wrap: anywhere", class)
		}
	}
}

// Saved is gross, with Stoop's own time left on, and the README badge's figure is a different measurement.
// No word on the page, in its script, its notes or its labels, calls any figure here net.
func TestDashboardNeverCallsAFigureNet(t *testing.T) {
	net := regexp.MustCompile(`(?i)\bnet\b`)
	for _, name := range []string{"dashboard.html", "dashboard.js", "dashboard.css"} {
		b, err := dashboardFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if m := net.Find(b); m != nil {
			t.Errorf("%s says %q", name, m)
		}
	}
}

func TestDashboardBrandCopiesMatchTheirSources(t *testing.T) {
	for copy, source := range map[string]string{
		"dashboard-logo.svg": "../../../assets/stoop-logo-on-light.svg",
		"dashboard-fog.webp": "../../../site/static/images/05-fog-800.webp",
	} {
		ours, err := dashboardFiles.ReadFile(copy)
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := os.ReadFile(filepath.FromSlash(source))
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		if !bytes.Equal(ours, theirs) {
			t.Errorf("%s has drifted from %s", copy, source)
		}
	}
	logo, _ := dashboardFiles.ReadFile("dashboard-logo.svg")
	inline := dashboardInlineLogo(string(logo))
	if strings.Contains(inline, "<title>") || strings.Contains(inline, "<?xml") || regexp.MustCompile(` width="\d+" height="\d+"`).MatchString(inline) {
		t.Errorf("inline lockup keeps its document parts: %.120s", inline)
	}
	if !strings.Contains(inline, `aria-hidden="true" focusable="false"`) || strings.Count(inline, `<path class="ink"`) != strings.Count(string(logo), `<path fill="#15181c"`) {
		t.Error("inline lockup is not hidden from assistive technology with its ink themed")
	}
}

// With STOOP_DASHBOARD_FIXTURES naming a directory of NAME.input.json histories, renders each to
// NAME.html and NAME.headers.json, so site/test/hosted-dashboard.browser.test.mjs can compare this
// presenter's pages with the ones it drives in a browser.
func TestDashboardRenderFixtures(t *testing.T) {
	dir := os.Getenv("STOOP_DASHBOARD_FIXTURES")
	if dir == "" {
		t.Skip("STOOP_DASHBOARD_FIXTURES is not set")
	}
	inputs, err := filepath.Glob(filepath.Join(dir, "*.input.json"))
	if err != nil || len(inputs) == 0 {
		t.Fatalf("no fixtures in %s: %v", dir, err)
	}
	for _, input := range inputs {
		raw, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		if err := Dashboard(rec, json.RawMessage(raw)); err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		name := strings.TrimSuffix(input, ".input.json")
		headers := map[string]string{}
		for k := range rec.Header() {
			headers[strings.ToLower(k)] = rec.Header().Get(k)
		}
		encoded, _ := json.Marshal(headers)
		if err := os.WriteFile(name+".html", rec.Body.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name+".headers.json", encoded, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
