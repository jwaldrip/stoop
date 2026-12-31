package hosted

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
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
	// A tab without an icon of its own keeps GitHub's from the sign-in. This one is the site's own, inside the page.
	icon, err := os.ReadFile(filepath.FromSlash("../../../assets/favicon-32.png"))
	if err != nil {
		t.Fatal(err)
	}
	link := `<link rel="icon" type="image/png" sizes="32x32" href="data:image/png;base64,` + base64.StdEncoding.EncodeToString(icon) + `">`
	if strings.Count(page, link) != 1 || strings.Count(page, "<link") != 1 {
		t.Error("the page does not have the Stoop icon as its one link element")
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
	// The tab icon is the one link element, and its address is only ever the token the presenter fills with the image.
	icon := []byte(`<link rel="icon" type="image/png" sizes="32x32" href="` + dashboardToken + `ICON__">`)
	if bytes.Count(page, icon) != 1 {
		t.Fatal("template has no tab icon")
	}
	page = bytes.Replace(page, icon, nil, 1)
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

func reportFixtureView(records []historyRow, repo, mode string, q reportQuery, now time.Time) reportView {
	live := make(map[string]labels, len(records))
	runs := make([]RunRecord, len(records))
	for i, r := range records {
		runs[i] = r.RunRecord
		live[fmt.Sprintf("%d/%d", r.Run.ID, r.Run.Attempt)] = labels{r.Branch, r.Workflow}
	}
	v := reportView{Schema: "stoop.hosted.history/2", Repo: repo, Mode: mode, Query: q}
	var page []RunRecord
	v.Summary, page, v.Page, v.Pages = summarize(runs, live, q, now)
	v.Rows = make([]historyRow, len(page))
	for i, r := range page {
		label := live[fmt.Sprintf("%d/%d", r.Run.ID, r.Run.Attempt)]
		v.Rows[i] = historyRow{RunRecord: r, Branch: label.Branch, Workflow: label.Workflow}
	}
	return v
}

func TestDashboardServesTotalsBeforeAnyPageRequest(t *testing.T) {
	rows := make([]historyRow, 41)
	for i := range rows {
		rows[i] = historyRow{RunRecord: dashboardTestRecord(int64(1000+i), "public"), Branch: new("public</script><b>")}
	}
	now := time.Unix(rows[0].Run.StartedAt, 0)
	query := reportQuery{Source: "all", Workflow: "all", Sort: "started", Dir: "desc", Page: 1}
	first := reportFixtureView(rows, "example/ci", "public", query, now)
	query.Page = 3
	last := reportFixtureView(rows, "example/ci", "public", query, now)
	for _, data := range []reportView{first, last} {
		_, page := dashboardRender(t, data)
		_, _, island := dashboardInline(t, page)
		var got reportView
		if err := json.Unmarshal([]byte(island), &got); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(island, "</script>") || got.Summary.All.Runs != len(rows) ||
			got.Summary.All.Commands != 410 || got.Summary.All.Measured != 0 ||
			got.Summary.All.Left != 41 || !reflect.DeepEqual(got.Summary, first.Summary) {
			t.Fatal("wrong full-history totals or unsafe label in initial response")
		}
		if got.Pages != 3 || got.Page != data.Page || !reflect.DeepEqual(got.Rows, data.Rows) {
			t.Fatal("the response did not preserve the selected page")
		}
	}
	if len(first.Rows) != 20 || len(last.Rows) != 1 || last.Rows[0].Run.ID != 1000 {
		t.Fatal("expected disjoint first and last pages")
	}
	for _, change := range []func(*reportView){
		func(v *reportView) { v.Page = 0 },
		func(v *reportView) { v.Rows = append(v.Rows, last.Rows...) },
		func(v *reportView) { v.Summary.All.Realized++ },
		func(v *reportView) { v.Mode = "private" },
	} {
		bad := first
		change(&bad)
		w := &dashboardWatch{}
		if Dashboard(w, bad) == nil || w.wrote || len(w.header) != 0 {
			t.Fatal("invalid aggregate or page reached the reader")
		}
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

// Saved is gross, with Stoop's own time left on. The one figure the page may call net is the README badge's, which
// Stoop Metrics works out and the page never does, so only the script's section that draws it says the word: the
// notes, the stylesheet and the rest of the script never do. Go cannot run the script, so
// site/test/hosted-dashboard.browser.test.mjs checks the drawn page: with no figure nothing says net, and with one
// only that figure does.
func TestDashboardSaysNetOnlyOfTheBadgeReading(t *testing.T) {
	net := regexp.MustCompile(`(?i)\bnet\b`)
	for _, name := range []string{"dashboard.html", "dashboard.css"} {
		b, err := dashboardFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if m := net.Find(b); m != nil {
			t.Errorf("%s says %q", name, m)
		}
	}
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	src := string(js)
	start := strings.Index(src, "\n  // ---------- the README badge ----------\n")
	if start < 0 {
		t.Fatal("script has no section for the README badge")
	}
	length := strings.Index(src[start+1:], "\n  // ---------- ")
	if length < 0 {
		t.Fatal("the README badge section has no end")
	}
	end := start + 1 + length
	inside := 0
	for _, at := range net.FindAllStringIndex(src, -1) {
		if at[0] < start || at[1] > end {
			line := strings.Count(src[:at[0]], "\n") + 1
			t.Errorf("dashboard.js says %q on line %d, outside the README badge section", src[at[0]:at[1]], line)
			continue
		}
		inside++
	}
	if inside == 0 {
		t.Error("the README badge section never says net, so the figure is not named for what it is")
	}
}

// Only the page's own report says whether its badge figure is the current one, and only when the service asked Stoop
// Metrics. The script takes that key from its first answer alone, under the name the service gives it, and refuses it
// anywhere else, so the key is left out, never null, when nothing was asked.
func TestDashboardSaysWhetherTheBadgeFigureIsCurrent(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	src := string(js)
	field, ok := reflect.TypeOf(reportSummary{}).FieldByName("BadgeLive")
	if !ok || field.Tag.Get("json") != "badge_live,omitempty" {
		t.Fatalf("the summary's badge_live is %q", field.Tag.Get("json"))
	}
	for _, want := range []string{
		`const LIVE_KEY = "badge_live";`,
		"const told = opening && isObject(s) && Object.hasOwn(s, LIVE_KEY);",
		`(told && typeof s[LIVE_KEY] !== "boolean")`,
		"validSummary(h.summary, mode === null)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("script no longer says %s", want)
		}
	}
	rows := []historyRow{{RunRecord: dashboardTestRecord(9001, "public")}}
	query := reportQuery{Source: "all", Workflow: "all", Sort: "started", Dir: "desc", Page: 1}
	read := &BadgeSnapshot{AsOf: 1797768000, Jobs: 340, NetSavedMS: 162779999}
	for name, tc := range map[string]struct {
		live *bool
		read *BadgeSnapshot
		want string
	}{
		"current":       {new(true), read, `"badge_snapshot":{"as_of":1797768000,"jobs":340,"net_saved_ms":162779999},"badge_live":true`},
		"no job":        {new(true), nil, `"badge_snapshot":null,"badge_live":true`},
		"not current":   {new(false), read, `"badge_snapshot":{"as_of":1797768000,"jobs":340,"net_saved_ms":162779999},"badge_live":false`},
		"not available": {new(false), nil, `"badge_snapshot":null,"badge_live":false`},
		"never asked":   {nil, nil, `"badge_snapshot":null}`},
	} {
		view := reportFixtureView(rows, "example/widgets", "public", query, time.Unix(rows[0].Run.StartedAt, 0))
		view.Summary.BadgeLive, view.Summary.BadgeSnapshot = tc.live, tc.read
		_, page := dashboardRender(t, view)
		if _, _, island := dashboardInline(t, page); !strings.Contains(island, tc.want) {
			t.Errorf("%s: the island lacks %s: %s", name, tc.want, island)
		}
	}
}

// The energy, the emissions and the drive are worked out from the same averages everywhere Stoop shows them, and the
// page names each one's source in its notes, as words and never as an address it could load.
func TestDashboardNamesItsEnergyAverages(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	for _, want := range []string{"const ENERGY_W = 5.4;", "const GRID_G = 460;", "const CAR_G = 400;"} {
		if !strings.Contains(string(js), want) {
			t.Errorf("script no longer says %s", want)
		}
	}
	page, _ := dashboardFiles.ReadFile("dashboard.html")
	for _, want := range []string{"Cloud Carbon Footprint", "Our World in Data", "US EPA's estimate for the tailpipe of a typical passenger vehicle (epa.gov/greenvehicles)", "Nothing here was metered."} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the notes no longer say %q", want)
		}
	}
}

// The page works out one attempt's overage itself and checks the service's, so its rates are the service's own: the
// same runner sizes, each at the rate it is published at, and the Namespace ones at their overage rate too.
func TestDashboardHoldsTheServicesRates(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	published, overage := map[string]int64{}, map[string]int64{}
	for _, m := range regexp.MustCompile(`(?m)^    "([a-z0-9-]+)": \{ name: .*?rate: (\d+)(?:, overage: (\d+))? \},$`).FindAllStringSubmatch(string(js), -1) {
		published[m[1]], _ = strconv.ParseInt(m[2], 10, 64)
		if m[3] != "" {
			overage[m[1]], _ = strconv.ParseInt(m[3], 10, 64)
		}
	}
	if !reflect.DeepEqual(published, ratesV2) {
		t.Errorf("the script's published rates are %v, not %v", published, ratesV2)
	}
	if !reflect.DeepEqual(overage, overageV2) {
		t.Errorf("the script's overage rates are %v, not %v", overage, overageV2)
	}
}

// The script checks a badge reading with the service's own rules (collector/internal/hosted/schema.go): the same
// three keys and no others, the same last moment it may be read at, and whole numbers in the safe range, the
// figure signed. Go cannot run the script, so this pins the facts it states; the browser test feeds the page every
// shape the service refuses.
func TestDashboardChecksABadgeReadingAsTheServiceDoes(t *testing.T) {
	js, _ := dashboardFiles.ReadFile("dashboard.js")
	src := string(js)
	keys := make([]string, 0, 3)
	typ := reflect.TypeOf(BadgeSnapshot{})
	for i := range typ.NumField() {
		keys = append(keys, `"`+strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]+`"`)
	}
	for _, want := range []string{
		"const SNAPSHOT_KEYS = [" + strings.Join(keys, ", ") + "];",
		fmt.Sprintf("const MAX_AS_OF = %d;", maxBadgeAsOf),
		"const MAX_ID = Number.MAX_SAFE_INTEGER;",
		"isInt(b.as_of, 1, MAX_AS_OF) && isInt(b.jobs, 1, MAX_ID) && isInt(b.net_saved_ms, -MAX_ID, MAX_ID)",
		`const read = v2 && Object.hasOwn(r, "badge_snapshot");`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("script no longer says %s", want)
		}
	}
	if maxSafeInteger != 1<<53-1 {
		t.Errorf("the service's safe range ends at %d, not where the script's Number.MAX_SAFE_INTEGER does", maxSafeInteger)
	}
}

// A reading reaches the page as the service stored it, and the presenter refuses one outside the closed shape
// before a byte goes out, as it does any other part of a record.
func TestDashboardCarriesABadgeReadingInItsClosedShape(t *testing.T) {
	rec, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	rec.BadgeSnapshot = &BadgeSnapshot{AsOf: 1797768000, Jobs: 340, NetSavedMS: -300}
	data := historyData{Schema: "stoop.hosted.history/1", Repo: "example/widgets", Mode: rec.Mode, Rows: []historyRow{{RunRecord: rec}}}
	_, page := dashboardRender(t, data)
	if _, _, island := dashboardInline(t, page); !strings.Contains(island, `"badge_snapshot":{"as_of":1797768000,"jobs":340,"net_saved_ms":-300}`) {
		t.Fatalf("the island lacks the reading as stored: %s", island)
	}
	decoded := func(t *testing.T) map[string]any {
		raw, _ := json.Marshal(data)
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// The same record as version 1: no cost, no comparison and no per-command pairs.
	toV1 := func(r map[string]any) {
		r["v"] = 1
		for _, k := range []string{"cost", "comparison"} {
			delete(r, k)
		}
		for _, c := range r["commands"].([]any) {
			delete(c.(map[string]any), "without_ms")
			delete(c.(map[string]any), "with_ms")
		}
	}
	plain := decoded(t)
	toV1(plain["rows"].([]any)[0].(map[string]any))
	delete(plain["rows"].([]any)[0].(map[string]any), "badge_snapshot")
	if err := Dashboard(&dashboardWatch{}, plain); err != nil {
		t.Fatalf("the record as version 1, with no reading, was refused: %v", err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"null reading":           func(r map[string]any) { r["badge_snapshot"] = nil },
		"reading with a handle":  func(r map[string]any) { r["badge_snapshot"].(map[string]any)["handle"] = "private" },
		"fractional figure":      func(r map[string]any) { r["badge_snapshot"].(map[string]any)["net_saved_ms"] = json.Number("-0.5") },
		"reading of no jobs":     func(r map[string]any) { r["badge_snapshot"].(map[string]any)["jobs"] = 0 },
		"reading past year 9999": func(r map[string]any) { r["badge_snapshot"].(map[string]any)["as_of"] = maxBadgeAsOf + 1 },
		"string figure":          func(r map[string]any) { r["badge_snapshot"].(map[string]any)["net_saved_ms"] = "-300" },
		"reading on version 1":   toV1,
	} {
		t.Run(name, func(t *testing.T) {
			m := decoded(t)
			mutate(m["rows"].([]any)[0].(map[string]any))
			w := &dashboardWatch{}
			if err := Dashboard(w, m); err == nil {
				t.Fatal("accepted")
			}
			if w.wrote || len(w.header) != 0 {
				t.Fatalf("wrote before refusing: headers %v", w.header)
			}
		})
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

// dashboardTestJob is one job's report of three commands: two stooped, one ran.
func dashboardTestJob(run string) *JobRecord {
	return &JobRecord{
		Run: run, Job: "build", SHA: strings.Repeat("ab", 20), Ref: "feature/widgets", RefKind: "pull_request", PR: new(int64(7)),
		StartedAt: 1793750400, UpdatedAt: 1793751000,
		Totals:     JobTotals{Commands: 3, Skipped: 2, CommandMS: 30000, LookupMS: 900, SavedMS: 59100},
		Comparison: &Comparison{WithoutMS: 90000, WithMS: 30000, Matched: 3},
	}
}

// dashboardTestProject is the report the service makes for the project at path: its provider, and each
// run added up from its jobs' reports.
func dashboardTestProject(t *testing.T, path, source, mode string, runs ...[]*JobRecord) projectReport {
	t.Helper()
	route, ok := parseProject(path)
	if !ok {
		t.Fatalf("no project is served at %s", path)
	}
	h := &Handler{providers: &providers{Providers: Providers{GitLab: map[string]string{"gitlab.com": "client"}, BitbucketClientID: "consumer"}}}
	rows := []projectRow{}
	for _, jobs := range runs {
		rows = append(rows, foldProjectRun(jobs, mode))
	}
	q := reportQuery{Source: "all", Workflow: "all", Sort: "started", Dir: "desc", Page: 1, Project: true}
	view := projectReport{Schema: "stoop.project.history/2", Repo: source, Mode: mode, Provider: h.projectProvider(route, Project{Source: source, Mode: mode}), Query: q}
	view.Summary, view.Rows, view.Page, view.Pages = summarizeRows(rows, nil, q, time.Unix(1793751000, 0), func(row *projectRow) (*RunRecord, *projectRow) {
		return &row.RunRecord, row
	})
	return view
}

const (
	dashboardTestIDs    = "0aa10000-0000-4000-a000-000000000001/0bb20000-0000-4000-a000-000000000002"
	dashboardTestGitLab = "/-/gitlab/gitlab.com/example-group/widgets"
)

// dashboardTestWords is what a page says before its script runs: its text, and the attributes that are
// read out.
func dashboardTestWords(t *testing.T, page string) string {
	t.Helper()
	style, script, island := dashboardInline(t, page)
	page = strings.NewReplacer(style, "", script, "", island, "").Replace(page)
	var words []string
	for _, m := range regexp.MustCompile(` (?:title|alt|aria-label|placeholder)="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		words = append(words, m[1])
	}
	return strings.Join(append(words, regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, "")), "\n")
}

// Each provider's page is the same pinned page in its own words, and what it says before its script
// runs, which is all a reader without one gets, never speaks of GitHub's runs or of figures only
// GitHub's reports have.
func TestDashboardServesAProjectInItsProvidersWords(t *testing.T) {
	github := regexp.MustCompile(`(?i)GitHub|\bplanner\b|\battempts?\b|\bshadow\b|\bNamespace\b|\boverage\b|\bbadge\b|\bnet\b`)
	for _, c := range []struct{ path, source, name, run, home string }{
		{dashboardTestGitLab, "gitlab.com/example-group/widgets", "GitLab", "pipeline", "https://gitlab.com/example-group/widgets"},
		{"/-/circleci/" + dashboardTestIDs + "/github.com/example/widgets", "github.com/example/widgets", "CircleCI", "workflow", "https://github.com/example/widgets"},
		{"/-/buildkite/" + dashboardTestIDs, "github.com/example/atlas", "Buildkite", "build", "https://github.com/example/atlas"},
		{"/-/bitbucket/" + dashboardTestIDs, "bitbucket.org/example/ledger", "Bitbucket Pipelines", "pipeline", "https://bitbucket.org/example/ledger"},
		// A repository whose name was not to be had is named by its IDs, with nowhere to link to.
		{"/-/bitbucket/" + dashboardTestIDs, "bitbucket.org/{0aa10000-0000-4000-a000-000000000001}/{0bb20000-0000-4000-a000-000000000002}", "Bitbucket Pipelines", "pipeline", ""},
	} {
		view := dashboardTestProject(t, c.path, c.source, "public", []*JobRecord{dashboardTestJob("4100")}, []*JobRecord{dashboardTestJob("4101")})
		rec, page := dashboardRender(t, view)
		style, script, island := dashboardInline(t, page)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src '"+dashboardSHA(script)+"'; style-src '"+dashboardSHA(style)+"'") {
			t.Errorf("%s: status %d, policy %q", c.name, rec.Code, rec.Header().Get("Content-Security-Policy"))
		}
		if strings.Contains(page, dashboardToken) {
			t.Errorf("%s: a token was left in the page", c.name)
		}
		short := dashboardShort(c.source)
		want := []string{
			"<title>" + short + " on " + c.name + " · stoop reports</title>", `<h1 id="title">` + dashboardHeadline(short) + "</h1>",
			`<body data-mode="public">`, `<a class="back" id="back" href="` + c.path + `" hidden>All ` + c.run + "s</a>",
			`<a href="` + c.path + `/data.json">JSON</a>`, "this project's " + c.name + " jobs",
		}
		if c.home != "" {
			want = append(want, `<a class="repo-link" id="repo-link" href="`+c.home+`">Source repository</a>`)
		} else if strings.Contains(page, `id="repo-link"`) {
			t.Errorf("%s: a link to a repository with no address", c.source)
		}
		for _, s := range want {
			if !strings.Contains(page, s) {
				t.Errorf("%s: page lacks %s", c.name, s)
			}
		}
		// Where a source is kept is part of its name.
		host, _, _ := strings.Cut(c.source, "/")
		if m := github.FindString(strings.ReplaceAll(dashboardTestWords(t, page), host, "")); m != "" {
			t.Errorf("%s: page says %q", c.name, m)
		}
		body, _ := json.Marshal(view)
		if island != string(body) {
			t.Errorf("%s: the data island is not what data.json serves", c.name)
		}
	}
	// A GitHub page keeps to its own words too.
	_, page := dashboardRender(t, dashboardTestHistory(historyRow{RunRecord: dashboardTestRecord(9001, "public")}))
	words := dashboardTestWords(t, page)
	for _, s := range []string{"Source repository", "ob-reported", "his project's", "reuse time"} {
		if strings.Contains(words, s) {
			t.Errorf("a GitHub page says %q", s)
		}
	}
	if !strings.Contains(words, "example/widgets on GitHub") {
		t.Error("a GitHub page lost its link to the repository")
	}
}

// One run's page holds that run and the way back to its project, and names a branch or a pipeline
// only as text.
func TestDashboardServesAProjectsRunOnItsOwnPage(t *testing.T) {
	hostile := "</script><script>window.__pwned=1</script><!-- \u2028 & <b>"
	job := dashboardTestJob("4100")
	job.Ref = hostile
	view := dashboardTestProject(t, dashboardTestGitLab, "gitlab.com/example-group/widgets", "private", []*JobRecord{job})
	row := view.Rows[0]
	row.Workflow = &hostile
	_, page := dashboardRender(t, projectRunPage{Schema: "stoop.project.run/1", Repo: view.Repo, Mode: view.Mode, Provider: view.Provider, Rows: []projectRow{row}})
	_, _, island := dashboardInline(t, page)
	if strings.ContainsAny(island, "<>&\u2028\u2029") {
		t.Fatalf("the data island carries raw markup characters: %q", island)
	}
	for _, s := range []string{`<a href="` + dashboardTestGitLab + `" id="crumb-repo"`, `<span class="mode">Private report</span>`} {
		if !strings.Contains(page, s) {
			t.Errorf("run page lacks %s", s)
		}
	}
	var got struct {
		Provider struct {
			SignIn string `json:"sign_in"`
		}
		Rows []struct {
			Key, Branch, Workflow string
			Run                   struct{ Attempt *int64 }
		}
		Next *string
	}
	if err := json.Unmarshal([]byte(island), &got); err != nil || len(got.Rows) != 1 || got.Next != nil {
		t.Fatalf("one run and nothing after it: %+v, %v", got, err)
	}
	if r := got.Rows[0]; r.Key != "4100" || r.Branch != hostile || r.Workflow != hostile || r.Run.Attempt != nil {
		t.Errorf("the run did not reach the page as it is: %+v", r)
	}
	if !strings.HasPrefix(got.Provider.SignIn, "/auth/gitlab/login?host=gitlab.com&return=") {
		t.Errorf("a private page signs in at %q", got.Provider.SignIn)
	}
}

// As for GitHub's pages, whatever the service could not mean is refused before a header or a byte goes
// out: a link that leaves for anywhere but the web, a total that does not add up, or a part of a report
// only GitHub has.
func TestDashboardRefusesAProjectWithoutWriting(t *testing.T) {
	refused := func(name string, data any) {
		t.Helper()
		w := &dashboardWatch{}
		if err := Dashboard(w, data); err == nil || w.wrote || len(w.header) != 0 {
			t.Errorf("%s: err %v, wrote %v, headers %v", name, err, w.wrote, w.header)
		}
	}
	fresh := func() projectReport {
		return dashboardTestProject(t, dashboardTestGitLab, "gitlab.com/example-group/widgets", "public", []*JobRecord{dashboardTestJob("4100")}, []*JobRecord{dashboardTestJob("4101")})
	}
	dashboardRender(t, fresh())
	for name, change := range map[string]func(*projectReport){
		"GitHub's schema":            func(v *projectReport) { v.Schema = "stoop.hosted.history/2" },
		"no source":                  func(v *projectReport) { v.Repo = "" },
		"a source with markup":       func(v *projectReport) { v.Repo = "gitlab.com/example/<b>" },
		"an unknown mode":            func(v *projectReport) { v.Mode = "internal" },
		"an unknown provider":        func(v *projectReport) { v.Provider.ID = "jenkins" },
		"another provider's path":    func(v *projectReport) { v.Provider.Path = "/-/bitbucket/" + dashboardTestIDs },
		"a provider with no words":   func(v *projectReport) { v.Provider.Run = "" },
		"a word with markup":         func(v *projectReport) { v.Provider.Name = "Git<b>Lab" },
		"a home that is no web page": func(v *projectReport) { v.Provider.Home = new("javascript:alert(1)") },
		"changes over plain HTTP":    func(v *projectReport) { v.Provider.Changes = new("http://gitlab.com/x/") },
		"commits behind a password":  func(v *projectReport) { v.Provider.Commits = new("https://u:p@gitlab.com/x/") },
		"a sign-in elsewhere":        func(v *projectReport) { v.Provider.SignIn = "//evil.example/login" },
		"no rows":                    func(v *projectReport) { v.Rows = nil },
		"a row short":                func(v *projectReport) { v.Rows = v.Rows[:1] },
		"a page past the last":       func(v *projectReport) { v.Page = 2 },
		"Saved that is not the gap":  func(v *projectReport) { v.Summary.All.Realized++ },
		"a planner's saving": func(v *projectReport) {
			v.Summary.All.Planner, v.Summary.All.Post = 1000, v.Summary.All.Post-1000
		},
		"no job-reported saving":   func(v *projectReport) { v.Summary.All.NetMS = nil },
		"an overage estimate":      func(v *projectReport) { v.Summary.All.Overage = new(reportOverage) },
		"a cost on unpriced time":  func(v *projectReport) { v.Summary.All.USD = 1 },
		"a badge's reading":        func(v *projectReport) { v.Summary.BadgeSnapshot = new(BadgeSnapshot) },
		"a list of workflows":      func(v *projectReport) { v.Summary.Workflows = append(v.Summary.Workflows, reportWorkflow{}) },
		"a day with a planner":     func(v *projectReport) { v.Summary.Days[0].Totals.Planner = 1 },
		"a row of another mode":    func(v *projectReport) { v.Rows[0].Mode = "private" },
		"a key with a slash":       func(v *projectReport) { v.Rows[0].Key = "a/b" },
		"a link out of the web":    func(v *projectReport) { v.Rows[0].URL = new("data:text/html,x") },
		"commands it does not say": func(v *projectReport) { v.Rows[0].Detail = "all" },
		"a last look, in public": func(v *projectReport) {
			v.Rows[0].Facts, v.Rows[0].Snapshot = &runFacts{Conclusion: "running"}, true
		},
		"GitHub's rate sheet": func(v *projectReport) { v.Rows[0].Cost.Rates = "stoop-rates/2" },
	} {
		bad := fresh()
		change(&bad)
		refused(name, bad)
	}
	good := fresh()
	run := projectRunPage{Schema: "stoop.project.run/1", Repo: good.Repo, Mode: good.Mode, Provider: good.Provider, Rows: good.Rows[:1]}
	dashboardRender(t, run)
	for name, change := range map[string]func(*projectRunPage){
		"a report's schema":     func(v *projectRunPage) { v.Schema = "stoop.project.history/2" },
		"no run":                func(v *projectRunPage) { v.Rows = nil },
		"two runs":              func(v *projectRunPage) { v.Rows = good.Rows },
		"more to come":          func(v *projectRunPage) { v.Next = new("c2") },
		"commands on this page": func(v *projectRunPage) { v.Rows = []projectRow{good.Rows[0]}; v.Rows[0].Detail = "page" },
	} {
		bad := run
		change(&bad)
		refused("run page: "+name, bad)
	}
}

// The template keeps GitHub's words and a project's apart by lines of their own. A part that never
// ends, or a marker out of place, would send one reader the other's words, so neither is served.
func TestDashboardSideKeepsOneKindOfPart(t *testing.T) {
	template := "a\n  __DASHBOARD_IF_GITHUB__\n  hub\n  __DASHBOARD_ELSE__\n  lab\n  __DASHBOARD_END__\nb\n__DASHBOARD_IF_GITHUB__\nonly\n__DASHBOARD_END__\nc\n"
	for github, want := range map[bool]string{true: "a\n  hub\nb\nonly\nc\n", false: "a\n  lab\nb\nc\n"} {
		if got, err := dashboardSide(template, github); err != nil || got != want {
			t.Errorf("github %v: %q, %v", github, got, err)
		}
	}
	for name, bad := range map[string]string{
		"a part with no end":    "__DASHBOARD_IF_GITHUB__\nx\n",
		"a part inside another": "__DASHBOARD_IF_GITHUB__\n__DASHBOARD_IF_GITHUB__\n__DASHBOARD_END__\n",
		"an end with no part":   "x\n__DASHBOARD_END__\n",
		"a turn with no part":   "__DASHBOARD_ELSE__\nx\n__DASHBOARD_END__\n",
		"two turns":             "__DASHBOARD_IF_GITHUB__\n__DASHBOARD_ELSE__\n__DASHBOARD_ELSE__\n__DASHBOARD_END__\n",
	} {
		for _, github := range []bool{true, false} {
			if got, err := dashboardSide(bad, github); err == nil {
				t.Errorf("%s: %q", name, got)
			}
		}
	}
}

// A heading breaks between the parts of a source, never at the hyphen in one, except in a part too long
// for the narrowest screen. An ID is cut to its first block and marked as cut.
func TestDashboardHeadlineBreaksBetweenParts(t *testing.T) {
	long := "a-name-of-more-than-twenty"
	for source, want := range map[string]string{
		"gitlab.com/my-group/app": `<span class="part">gitlab.com/</span><wbr><span class="part">my-group/</span><wbr><span class="part">app</span>`,
		"gitlab.com/" + long:      `<span class="part">gitlab.com/</span><wbr>` + long,
		"bitbucket.org/{0aa10000-0000-4000-a000-000000000001}/{0bb20000-0000-4000-a000-000000000002}": `<span class="part">bitbucket.org/</span><wbr><span class="part">{0aa10000…}/</span><wbr><span class="part">{0bb20000…}</span>`,
		"a&b/c": `<span class="part">a&amp;b/</span><wbr><span class="part">c</span>`,
	} {
		if got := dashboardHeadline(dashboardShort(source)); got != want {
			t.Errorf("%s: %s", source, got)
		}
	}
}

// dashboardTestProjectRows reads a project's rows back from their JSON. That form leaves out what the
// service keeps to itself, its sort key and its stand-ins for what only GitHub has, so they are put back
// as foldProjectRun makes them.
func dashboardTestProjectRows(t *testing.T, raw json.RawMessage) []projectRow {
	t.Helper()
	var rows []projectRow
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rows); err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		row := &rows[i]
		row.Run.ID, row.Run.Attempt, row.Run.WorkflowID, row.Run.HeadSHA = projectRunID(row.Key), 1, 1, unknownProjectSHA
		if row.Commit != nil {
			row.Run.HeadSHA = *row.Commit
		}
	}
	return rows
}

// dashboardTestFold has the service add up each run's own job reports, and checks that the row beside
// them says the same. The link, names, result and commands are put on a row after that, by the route.
func dashboardTestFold(t *testing.T, name string, rows []projectRow, jobs [][]*JobRecord, mode string) {
	t.Helper()
	if len(rows) != len(jobs) {
		t.Fatalf("%s: %d rows and %d runs of jobs", name, len(rows), len(jobs))
	}
	for i := range rows {
		row, got := &rows[i], foldProjectRun(jobs[i], mode)
		got.URL, got.Workflow, got.Facts, got.Snapshot = row.URL, row.Workflow, row.Facts, row.Snapshot
		got.Detail, got.Commands, got.Truncated = row.Detail, row.Commands, row.Truncated
		folded, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		given, err := json.Marshal(*row)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(folded, given) {
			t.Fatalf("%s: run %s is\n%s\nand its jobs come to\n%s", name, row.Key, given, folded)
		}
		if err := validateProjectRow(row); err != nil {
			t.Fatalf("%s: run %s: %v", name, row.Key, err)
		}
	}
}

// With STOOP_DASHBOARD_FIXTURES naming a directory of NAME.input.json histories, renders each to
// NAME.html and NAME.headers.json, so site/test/hosted-dashboard.browser.test.mjs can compare this
// presenter's pages with the ones it drives in a browser. NAME.records.json holds a question instead:
// the runs of a report and what is asked of them, answered in NAME.view.json. A project's also holds
// each run's job reports.
func TestDashboardRenderFixtures(t *testing.T) {
	dir := os.Getenv("STOOP_DASHBOARD_FIXTURES")
	if dir == "" {
		t.Skip("STOOP_DASHBOARD_FIXTURES is not set")
	}
	sets, err := filepath.Glob(filepath.Join(dir, "*.records.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range sets {
		var set struct {
			Now      int64           `json:"now"`
			Repo     string          `json:"repo"`
			Mode     string          `json:"mode"`
			Rows     json.RawMessage `json:"rows"`
			Provider *providerView   `json:"provider"`
			Jobs     [][]*JobRecord  `json:"jobs"`
			Query    struct {
				reportQuery
				Page    int  `json:"page"`
				Overage bool `json:"overage"`
			} `json:"query"`
		}
		raw, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &set); err != nil {
			t.Fatal(err)
		}
		q := set.Query.reportQuery
		q.Page, q.Overage = set.Query.Page, set.Query.Overage
		var view any
		if set.Provider != nil {
			q.Project, q.Overage = true, false
			rows := dashboardTestProjectRows(t, set.Rows)
			dashboardTestFold(t, input, rows, set.Jobs, set.Mode)
			report := projectReport{Schema: "stoop.project.history/2", Repo: set.Repo, Mode: set.Mode, Provider: *set.Provider, Query: q}
			report.Summary, report.Rows, report.Page, report.Pages = summarizeRows(rows, nil, q, time.Unix(set.Now, 0), func(row *projectRow) (*RunRecord, *projectRow) {
				return &row.RunRecord, row
			})
			view = report
		} else {
			var rows []historyRow
			if err := json.Unmarshal(set.Rows, &rows); err != nil {
				t.Fatal(err)
			}
			view = reportFixtureView(rows, set.Repo, set.Mode, q, time.Unix(set.Now, 0))
		}
		body, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(strings.TrimSuffix(input, ".records.json")+".view.json", body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inputs, err := filepath.Glob(filepath.Join(dir, "*.input.json"))
	if err != nil || len(inputs)+len(sets) == 0 {
		t.Fatalf("no fixtures in %s: %v", dir, err)
	}
	for _, input := range inputs {
		raw, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		var meta struct {
			Schema string          `json:"schema"`
			Rows   json.RawMessage `json:"rows"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		var data any = json.RawMessage(raw)
		switch meta.Schema {
		case "stoop.project.history/2":
			var view projectReport
			if err := json.Unmarshal(raw, &view); err != nil {
				t.Fatalf("%s: %v", input, err)
			}
			view.Rows = dashboardTestProjectRows(t, meta.Rows)
			data = view
		case "stoop.project.run/1":
			var view projectRunPage
			if err := json.Unmarshal(raw, &view); err != nil {
				t.Fatalf("%s: %v", input, err)
			}
			view.Rows = dashboardTestProjectRows(t, meta.Rows)
			data = view
		case "stoop.hosted.history/2":
			var view reportView
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&view); err != nil {
				t.Fatalf("%s: %v", input, err)
			}
			data = view
		}
		rec := httptest.NewRecorder()
		if err := Dashboard(rec, data); err != nil {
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
