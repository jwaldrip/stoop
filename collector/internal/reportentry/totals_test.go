package reportentry

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/totals"
)

// reading is an artificial one: 30 days in the middle of a longer count, with every group present.
func reading(edit func(*totals.Response)) *totals.Response {
	repositories := int64(12)
	// Developer machines do not report. Anything here must never reach the page.
	developer := totals.Metrics{Checks: 777_111, Skipped: 777_222, SavedMS: 777_333, NetSavedMS: 777_444, InputsChecked: 777_555}
	r := &totals.Response{
		V: 1, AsOf: "2026-03-31T18:20:05Z",
		Last30: totals.Window{
			From: "2026-03-02", To: "2026-03-31", Projects: &repositories, Jobs: 5_200, JobsSkipping: 3_100,
			Metrics:   totals.Metrics{Checks: 20_000, Skipped: 8_250, SavedMS: 1_801_840_000, OverheadMS: 432_950_000, NetSavedMS: 1_368_890_000},
			Developer: developer,
			Work:      &totals.Work{Jobs: 4_000, BaselineMS: 3_240_000_000, WorkMS: 2_160_030_000},
		},
		Since: totals.SinceWindow{Complete: true, CompleteFrom: "2026-01-10", Window: totals.Window{
			From: "2026-01-10", To: "2026-03-31", Jobs: 9_000, JobsSkipping: 5_000,
			Metrics:   totals.Metrics{Checks: 31_000, Skipped: 12_000, SavedMS: 2_600_000_000, OverheadMS: 439_700_000, NetSavedMS: 2_160_300_000},
			Developer: developer,
		}},
	}
	if edit != nil {
		edit(r)
	}
	return r
}

func render(t *testing.T, data *totals.Response) (http.Header, string) {
	t.Helper()
	w := httptest.NewRecorder()
	ServeTotals(w, data)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	return w.Header(), w.Body.String()
}

var (
	styleElement = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	tag          = regexp.MustCompile(`<[^>]*>`)
	spaces       = regexp.MustCompile(`\s+`)
)

// words is what a reader is told, without the markup it is told in.
func words(page string) string {
	page = tag.ReplaceAllString(styleElement.ReplaceAllString(page, ""), " ")
	return spaces.ReplaceAllString(html.UnescapeString(page), " ")
}

func wants(t *testing.T, text string, said ...string) {
	t.Helper()
	for _, s := range said {
		if !strings.Contains(text, s) {
			t.Errorf("missing %q", s)
		}
	}
}

func refuses(t *testing.T, text string, unsaid ...string) {
	t.Helper()
	for _, s := range unsaid {
		if strings.Contains(text, s) {
			t.Errorf("says %q", s)
		}
	}
}

func TestTotalsReading(t *testing.T) {
	_, page := render(t, reading(nil))
	text := words(page)
	wants(t, text,
		"Net CI time saved in the last 30 days", "2 weeks, 1 day, 20 hours, 14 minutes",
		"saved by stooped checks 2w, 6d, 20h, 30m", "Stoop’s own overhead 5d, 16m", "net 2w, 1d, 20h, 14m",
		"From 5,200 CI jobs in 12 projects, 2 Mar to 31 Mar 2026, UTC. Read 31 Mar 2026, 18:20:05 UTC.",
		"Each CI provider verifies the sender, not the measurements.",
		"Since launch on 10 Jan 2026: 3w, 4d, 5m net , from 9,000 jobs and 31,000 checks, 12,000 of them stooped. Every day since then is counted for job metrics.",
		"41.2% of checks stooped 8,250 stooped 11,750 ran 20,000 checks in all. 3,100 of 5,200 jobs had a check stooped.",
		"33.3% of command work never ran 1w, 5d, 11h, 59m never ran 3w, 4d, 1m ran 5w, 2d, 12h in all, from the 4,000 of 5,200 jobs with complete timings. Gross:",
		"about 2.1 kWh of electricity", "about 940 g CO 2 e", "driving 2.4 miles in a typical car", "Modeled, not metered.", "(5.4 W)", "460 g CO", "about 400 g of CO",
	)
	refuses(t, text, "777,", "777111", "had no recorded time", "incomplete", "unavailable")
	// The blue ends where the net does, and each bar where its share does.
	wants(t, page, `<rect width="75.97%"`, `<rect width="41.25%"`, `<rect width="33.33%"`)
}

func TestReportOnlySavingsAndShorterRetention(t *testing.T) {
	_, page := render(t, reading(func(r *totals.Response) {
		projects := int64(0)
		r.Last30 = totals.Window{
			From: r.Last30.From, To: r.Last30.To, Projects: &projects,
			Metrics: totals.Metrics{SavedMS: 3_364_800_000, NetSavedMS: 3_364_800_000},
			Planned: &totals.Planned{From: r.Last30.From, SavedMS: 3_364_800_000},
		}
		r.Since.From = "2025-09-01"
		r.Since.Planned = &totals.Planned{From: "2026-01-01", SavedMS: 3_364_800_000}
		r.Since.SavedMS += r.Since.Planned.SavedMS
		r.Since.NetSavedMS += r.Since.Planned.SavedMS
	}))
	text := words(page)
	wants(t, text, "net 5w, 3d, 22h, 40m", "Public and private reports credit 5w, 3d, 22h, 40m",
		"prelaunch savings only from 1 Jan 2026 on", "about 5 kWh")
	refuses(t, text, "No jobs counted", "of checks stooped", "of command work never ran")
}

func TestTotalsSayWhenCountingBeganInsideThe30Days(t *testing.T) {
	young := reading(func(r *totals.Response) {
		r.Since.Window, r.Since.Projects = r.Last30, nil
		r.Since.From, r.Since.CompleteFrom = "2026-03-20", "2026-03-20"
	})
	_, page := render(t, young)
	text := words(page)
	wants(t, text, "in 12 projects. Read", "Counting began on 20 Mar 2026, so this is also the total since launch. Every day since then is counted for job metrics.")
	refuses(t, text, "2 Mar", "Since launch on")

	// A day missing from one count and not the other makes them two totals again.
	young.Since.Jobs++
	_, page = render(t, young)
	wants(t, words(page), "2 Mar to 31 Mar 2026, UTC.", "Since launch on 20 Mar 2026: 2w, 1d, 20h, 14m net")
}

func TestTotalsWithoutANetMakeNoClaim(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*totals.Response)
		says []string
	}{
		"loss": {func(r *totals.Response) {
			r.Last30.Metrics = totals.Metrics{Checks: 214, Skipped: 96, SavedMS: 1_190_000, OverheadMS: 2_064_500, NetSavedMS: -874_500}
		}, []string{"In the last 30 days No net saving", "saved by stooped checks 19m", "Stoop’s own overhead 34m", "net −15m"}},
		"nothing either way": {
			func(r *totals.Response) { r.Last30.Metrics = totals.Metrics{Checks: 3} },
			[]string{"No net saving", "0.0% of checks stooped 0 stooped 3 ran"},
		},
		"no jobs in 30 days": {func(r *totals.Response) {
			zero := int64(0)
			r.Last30 = totals.Window{From: r.Last30.From, To: r.Last30.To, Projects: &zero, Work: &totals.Work{}}
			r.Since.Complete, r.Since.CompleteFrom, r.Since.UnverifiedDays, r.Since.PendingDays = false, "2026-02-20", 3, 1
		}, []string{
			"No jobs counted", "The 30 days run from 2 Mar to 31 Mar 2026, UTC.", "Since launch on 10 Jan 2026: 3w, 4d, 5m net",
			"The since-launch totals are incomplete: 3 days could not be verified, and 1 day is still being recovered. Days from 20 Feb 2026 on are complete.",
		}},
		"nothing counted": {func(r *totals.Response) {
			r.Last30 = totals.Window{From: r.Last30.From, To: r.Last30.To}
			r.Since = totals.SinceWindow{Window: totals.Window{From: r.Last30.To, To: r.Last30.To}, Complete: true, CompleteFrom: r.Last30.To}
		}, []string{"No jobs counted yet", "Read 31 Mar 2026, 18:20:05 UTC."}},
		"since launch too": {func(r *totals.Response) {
			r.Last30.Metrics = totals.Metrics{Checks: 1, OverheadMS: 5, NetSavedMS: -5}
			r.Since.Metrics = totals.Metrics{Checks: 2, OverheadMS: 9, NetSavedMS: -9}
		}, []string{"No net saving", "Since launch on 10 Jan 2026: no net saving"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, page := render(t, reading(c.edit))
			text := words(page)
			wants(t, text, append(c.says, "With no net time saved, there is nothing to estimate.", "Open a CI report")...)
			refuses(t, text, "kWh", "miles", "Net CI time saved in the last 30 days")
			// The ledge that is drawn as far as the net, and the name on it.
			refuses(t, page, `class="ledge"`, "<span>net</span>")
		})
	}
}

// With no net, the ledge is as long as Stoop's own time, and what stooped checks saved is drawn along it.
func TestLossIsDrawnToScale(t *testing.T) {
	const own = `<rect class="own" y="52%" width="100%"`
	for name, c := range map[string]struct {
		saved, own   int64
		says         string
		draws, omits []string
	}{
		"a loss": {
			1_190_000, 2_064_500, "19m saved by stooped checks 34m Stoop’s own overhead 15m more than was saved",
			[]string{own, `<rect width="57.64%"`, `<rect class="over" x="57.64%"`, `<p class="on">`},
			[]string{`<p class="after">`},
		},
		"mostly overhead": {
			86_400_000, 432_000_000, "1d saved by stooped checks 5d Stoop’s own overhead 4d more than was saved",
			[]string{own, `<rect width="20.00%"`, `<rect class="over" x="20.00%"`, `<p class="after"><svg width="20.00%"`},
			[]string{`<p class="on">`},
		},
		"nothing saved": {
			0, 2_040_000, "0m saved by stooped checks 34m Stoop’s own overhead 34m more than was saved",
			[]string{own, `<rect width="0.00%"`, `<rect class="over" x="0.00%"`, `<p class="after">`},
			[]string{`<p class="on">`},
		},
		"even": {
			1_200_000, 1_200_000, "20m saved by stooped checks 20m Stoop’s own overhead",
			[]string{own, `<rect width="100.00%"`, `<p class="on">`},
			[]string{`class="over"`, "than was saved"},
		},
		"neither": {
			0, 0, "0m saved by stooped checks 0m Stoop’s own overhead",
			[]string{`<rect class="own" y="52%" width="0%"`, `<rect width="0%"`, `<p class="after">`},
			[]string{own, `class="over"`, "than was saved"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, page := render(t, reading(func(r *totals.Response) {
				r.Last30.SavedMS, r.Last30.OverheadMS, r.Last30.NetSavedMS = c.saved, c.own, c.saved-c.own
			}))
			wants(t, words(page), c.says)
			wants(t, page, append(c.draws, `class="ledge loss"`)...)
			refuses(t, page, c.omits...)
		})
	}

	_, page := render(t, reading(func(r *totals.Response) { r.Last30 = totals.Window{From: r.Last30.From, To: r.Last30.To} }))
	wants(t, page, `class="ledge bare"`)
	refuses(t, page, "<rect", `class="ledge loss"`)
}

func TestTotalsSayWhatIsMissing(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*totals.Response)
		says string
	}{
		"no work group":      {func(r *totals.Response) { r.Last30.Work = nil }, "Command work is not available for these days."},
		"no job timed":       {func(r *totals.Response) { r.Last30.Work = &totals.Work{} }, "Command work is not available for these days: 0 of 5,200 jobs had complete timings."},
		"timed jobs idle":    {func(r *totals.Response) { r.Last30.Work = &totals.Work{Jobs: 7} }, "the 7 of 5,200 jobs with complete timings recorded none."},
		"no project count":   {func(r *totals.Response) { r.Last30.Projects = nil }, "From 5,200 CI jobs, 2 Mar"},
		"untimed skip":       {func(r *totals.Response) { r.Last30.SkippedUnknown = 1 }, "1 stooped check had no recorded time and counts as no saving."},
		"untimed skips":      {func(r *totals.Response) { r.Last30.SkippedUnknown = 1_830 }, "1,830 stooped checks had no recorded time and count as no saving."},
		"unverified days":    {func(r *totals.Response) { r.Since.Complete, r.Since.UnverifiedDays = false, 1 }, "incomplete: 1 day could not be verified. Days from 10 Jan 2026 on are complete."},
		"incomplete, untold": {func(r *totals.Response) { r.Since.Complete = false }, "The since-launch totals are incomplete. Days from"},
	} {
		t.Run(name, func(t *testing.T) {
			_, page := render(t, reading(c.edit))
			text := words(page)
			wants(t, text, c.says, "2w, 1d, 20h, 14m", "about 2.1 kWh")
			if strings.Contains(c.says, "ommand work") {
				refuses(t, text, "never ran")
			}
		})
	}
}

// Whatever the state, the page is the way to a report: 200, uncached, one form, one icon, nothing to load.
func TestTotalsAlwaysServeTheLookup(t *testing.T) {
	for name, data := range map[string]*totals.Response{
		"reading":     reading(nil),
		"unavailable": nil,
		"undated":     reading(func(r *totals.Response) { r.AsOf = "yesterday" }),
		"no such day": reading(func(r *totals.Response) { r.Since.CompleteFrom = "2026-02-30" }),
	} {
		t.Run(name, func(t *testing.T) {
			h, page := render(t, data)
			for key, want := range map[string]string{"Cache-Control": "no-store", "Content-Type": "text/html; charset=utf-8", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow"} {
				if h.Get(key) != want {
					t.Errorf("%s: %q", key, h.Get(key))
				}
			}
			styles := styleElement.FindAllStringSubmatch(page, -1)
			if len(styles) != 1 {
				t.Fatalf("%d style elements", len(styles))
			}
			sum := sha256.Sum256([]byte(styles[0][1]))
			// A private report ends the form's redirects at GitHub's sign-in, which a browser checks too.
			want := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com"
			if got := h.Get("Content-Security-Policy"); got != want {
				t.Errorf("policy %q", got)
			}
			// The policy would drop any of these without a word.
			refuses(t, page, "<script", ` style="`, "@import", "url(", `src="http`, "__ENTRY", "ZgotmplZ")
			for part, n := range map[string]int{`<form action="/" method="get">`: 1, `<label for="repo">`: 1, `name="repo"`: 1, "<h1": 1, "<main": 1, `rel="icon"`: 1, IconData(): 1, "Open a CI report": 1} {
				if got := strings.Count(page, part); got != n {
					t.Errorf("%d of %.40q", got, part)
				}
			}
			if name != "reading" {
				text := words(page)
				wants(t, text, "The totals across all projects are unavailable right now. You can still open a project’s report.")
				refuses(t, text, "kWh", "Net CI time", "stooped", "Since launch")
			}
		})
	}
}

func TestLegacyPageStaysApart(t *testing.T) {
	w := httptest.NewRecorder()
	Serve(w, false)
	refuses(t, w.Body.String(), "<form", ".sheet", `class="ledge"`, "Net CI time", "kWh")
	if policy := w.Header().Get("Content-Security-Policy"); !strings.HasSuffix(policy, "form-action 'none'") {
		t.Errorf("policy %q", policy)
	}
}

// A reader who checks a sum finds it right, and no saving is ever rounded up.
func TestTotalsShownAddUp(t *testing.T) {
	minutesOf := func(text string) int64 {
		var m int64
		negative := strings.HasPrefix(text, "\u2212")
		for _, p := range strings.Split(strings.TrimPrefix(text, "\u2212"), ", ") {
			n, err := strconv.ParseInt(strings.ReplaceAll(p[:len(p)-1], ",", ""), 10, 64)
			if err != nil {
				t.Fatalf("%q: %v", text, err)
			}
			factor := map[byte]int64{'y': 365 * 1440, 'w': 7 * 1440, 'd': 1440, 'h': 60, 'm': 1}[p[len(p)-1]]
			if factor == 0 {
				t.Fatalf("unexpected unit: %q", p)
			}
			m += n * factor
		}
		if negative {
			return -m
		}
		return m
	}
	random := rand.New(rand.NewPCG(1, 2))
	for range 2_000 {
		saved, own := random.Int64N(4e12)+60_000, random.Int64N(5e12)+60_000
		full := random.Int64N(9e12) + 7_200_000
		ran := random.Int64N(full-7_200_000+1) + 3_600_000
		v := readTotals(reading(func(r *totals.Response) {
			r.Last30.SavedMS, r.Last30.OverheadMS, r.Last30.NetSavedMS = saved, own, saved-own
			r.Last30.Work = &totals.Work{Jobs: 1, BaselineMS: full, WorkMS: ran}
		}))
		if net := saved - own; net <= -60_000 || net >= 60_000 {
			s, o, n := minutesOf(v.Sum.Saved), minutesOf(v.Sum.Own), minutesOf(v.Sum.Net)
			if s-o != n || n*60_000 > net || o < own/60_000 || o > own/60_000+1 {
				t.Fatalf("saved %d less %d: shown %+v", saved, own, *v.Sum)
			}
			if (v.Loss != nil) != (net < 0) || v.Loss != nil && minutesOf(v.Loss.More) != o-s {
				t.Fatalf("saved %d less %d: shown %+v, drawn %+v", saved, own, *v.Sum, v.Loss)
			}
		}
		work := v.Rows[len(v.Rows)-1]
		never, did := minutesOf(strings.TrimSuffix(work.Out, " never ran")), minutesOf(strings.TrimSuffix(work.Ran, " ran"))
		if whole, _, _ := strings.Cut(work.Note, " in all"); never+did != minutesOf(whole) || never*60_000 > full-ran {
			t.Fatalf("%d of %d ran: shown %+v", ran, full, work)
		}
	}
}

func TestHeadlineRoundsLikeTheBadge(t *testing.T) {
	for ms, want := range map[int64]string{
		1:              "under 1 minute",
		59_999:         "under 1 minute",
		60_000:         "1 minute",
		3_600_000:      "1 hour",
		3_719_999:      "1 hour, 1 minute",
		86_399_999:     "23 hours, 59 minutes",
		3_364_800_000:  "5 weeks, 3 days, 22 hours, 40 minutes",
		3_600_000_000:  "5 weeks, 6 days, 16 hours",
		31_536_000_000: "1 year",
	} {
		if _, long, _ := headline(ms); long != want {
			t.Errorf("%d ms: %q, want %q", ms, long, want)
		}
	}
}

func TestEstimate(t *testing.T) {
	const hour = 3_600_000
	for hours, want := range map[int64]estimate{
		1:         {"about 0.0054 kWh", "about 2.5 g", "under 0.01 miles"},
		161:       {"about 0.87 kWh", "about 400 g", "1 mile"},
		400:       {"about 2.2 kWh", "about 990 g", "2.5 miles"},
		402:       {"about 2.2 kWh", "about 1 kg", "2.5 miles"},
		1_000_000: {"about 5,400 kWh", "about 2,500 kg", "6,200 miles"},
	} {
		if got := *estimated(hours * hour); got != want {
			t.Errorf("%d h: %+v, want %+v", hours, got, want)
		}
	}
	if got := *estimated(1); got != (estimate{"under 0.0001 kWh", "under 0.01 g", "under 0.01 miles"}) {
		t.Errorf("1 ms: %+v", got)
	}

	// The repository reports estimate from the same averages, so one hour is worth the same on both.
	script, err := os.ReadFile("../hosted/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]float64{"ENERGY_W": runnerWatts, "GRID_G": gramsPerKWh} {
		if !strings.Contains(string(script), "const "+name+" = "+strconv.FormatFloat(value, 'f', -1, 64)+";") {
			t.Errorf("%s is not %v in the repository reports", name, value)
		}
	}
}
