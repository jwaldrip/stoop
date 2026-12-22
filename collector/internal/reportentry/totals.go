package reportentry

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/duration"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

//go:embed totals.html
var totalsMain string

//go:embed totals.css
var totalsCSS string

// The estimate rests on three averages, never on a meter. The repository reports use the same ones, and
// ENERGY_W and GRID_G in internal/hosted/dashboard.js name the sources of the first two: a 2-vCPU Linux
// runner at half load, and the world's electricity in 2025. The third is the US EPA's typical passenger
// vehicle (epa.gov/greenvehicles/greenhouse-gas-emissions-typical-passenger-vehicle).
const (
	runnerWatts  = 5.4
	gramsPerKWh  = 460
	gramsPerMile = 400
)

var (
	totalsHead, totalsTail []byte
	totalsBody             *template.Template
	totalsPolicy           = contentPolicy(css+totalsCSS) + lookupTargets
)

// The bar, the icon and the plate come from entry.html, so both pages keep one copy of each.
func init() {
	head, rest, _ := strings.Cut(dress(css+totalsCSS), `<main id="report-entry">`)
	_, rest, _ = strings.Cut(rest, "__ENTRY_NAV__")
	plate, tail, _ := strings.Cut(rest, "</main>")
	totalsHead, totalsTail = []byte(head), []byte(tail)
	totalsBody = template.Must(template.New("totals").Parse(strings.NewReplacer(
		"__ENTRY_LOOKUP__", lookup,
		"__ENTRY_PLATE__", strings.TrimSpace(plate),
		"__ENTRY_WATTS__", strconv.FormatFloat(runnerWatts, 'f', -1, 64),
		"__ENTRY_GRID__", strconv.Itoa(gramsPerKWh),
		"__ENTRY_CAR__", strconv.Itoa(gramsPerMile),
	).Replace(totalsMain)))
}

// ServeTotals shows the public totals over every repository's CI jobs beside the way into one
// repository's report. With no reading to show, it is still that way in and says the totals are missing.
func ServeTotals(w http.ResponseWriter, data *totals.Response) {
	var body bytes.Buffer
	if err := totalsBody.Execute(&body, readTotals(data)); err != nil {
		Serve(w, true)
		return
	}
	headers(w, totalsPolicy)
	for _, part := range [][]byte{totalsHead, body.Bytes(), totalsTail} {
		_, _ = w.Write(part)
	}
}

// view is the page's figures as text, so the template only places them.
type view struct {
	Said, None string // what the headline counts, and the words in place of a figure
	Net        []part
	NetLong    string // the same figure, spelled out for a screen reader
	Fit        string // the classes that size the figure to its column
	Kept       string // the net as a share of the time stooped checks saved: how much of the ledge is blue
	NameNet    bool   // whether the blue is long enough to carry its name
	NameOwn    string // where the pale takes its own: inside, or beside it when it is short
	Loss       *loss  // the ledge instead, when there is no net to draw
	Sum        *sum
	From       string // the jobs behind the headline, and the days they reported in
	Since      *since
	Gaps, Read string
	Planned    string
	Retention  string
	Untimed    string
	Rows       []row
	Unmeasured string
	Estimate   *estimate
}

type part struct{ N, Unit string }

// sum is the ledge in figures: what stooped checks saved, less Stoop's own overhead, is the net.
type sum struct{ Saved, Own, Net string }

// loss is what stooped checks saved against Stoop's own overhead, which is then the longer: two lengths
// from one zero. More is how far the second runs past the first. After means the first is too short to
// carry its name, which then follows it.
type loss struct {
	Saved, Own, More string
	After            bool
}

// since is the whole count. Same means it is the headline's: counting began inside the 30 days.
type since struct {
	Same                                bool
	Launch, Net, Jobs, Checks, OfChecks string
}

// row is one share of the work, over a bar drawn to it.
type row struct{ Share, Of, Width, Out, Ran, Note string }

type estimate struct{ Electricity, Emissions, Miles string }

// readTotals words a reading. Counting policy and validation belong to the collector and to the caller; a
// reading whose dates cannot be read is no reading, because its figures could not say what they cover.
func readTotals(data *totals.Response) *view {
	if data == nil {
		return nil
	}
	dated := true
	day := func(text string) time.Time {
		t, err := time.Parse(time.DateOnly, text)
		dated = dated && err == nil
		return t
	}
	last, all := data.Last30, data.Since
	from, to, launch, completeFrom := day(last.From), day(last.To), day(all.From), day(all.CompleteFrom)
	read, err := time.Parse(time.RFC3339, data.AsOf)
	if err != nil || !dated {
		return nil
	}

	v := &view{Read: read.UTC().Format("2 Jan 2006, 15:04:05") + " UTC"}
	if p := last.Planned; p != nil {
		v.Planned = clock(p.SavedMS)
	}
	if p := all.Planned; p != nil && p.From > all.From {
		start := day(p.From)
		if !dated {
			return nil
		}
		v.Retention = "The since-launch figure includes prelaunch savings only from " + start.Format("2 Jan 2006") + " on."
	}
	noRecent := last.Jobs == 0 && last.SavedMS == 0
	switch {
	case all.Jobs == 0 && all.SavedMS == 0 && noRecent:
		v.Said, v.None = "Net CI time saved", "No jobs counted yet"
		return v
	case noRecent:
		v.Said, v.None = "In the last 30 days", "No jobs counted"
	case last.NetSavedMS <= 0:
		v.Said, v.None = "In the last 30 days", "No net saving"
		v.Loss = &loss{Saved: "0%", Own: "0%", After: last.SavedMS*2 <= last.OverheadMS}
		if last.OverheadMS > 0 {
			v.Loss.Saved, v.Loss.Own = width(last.SavedMS, last.OverheadMS), "100%"
		}
		if last.NetSavedMS < 0 {
			v.Loss.More = written(-minutes(last.NetSavedMS))
		}
	default:
		v.Said = "Net CI time saved in the last 30 days"
		v.Net, v.NetLong, v.Fit = headline(last.NetSavedMS)
		v.Kept = width(last.NetSavedMS, last.SavedMS)
		v.NameNet = last.NetSavedMS >= last.SavedMS/5*2
		if last.OverheadMS >= last.SavedMS/5 {
			v.NameOwn = "inside"
		} else if last.OverheadMS > 0 {
			v.NameOwn = "beside"
		}
		v.Estimate = estimated(last.NetSavedMS)
	}

	v.Since = &since{
		Same:     !launch.Before(from) && all.Jobs == last.Jobs && all.Metrics == last.Metrics,
		Launch:   launch.Format("2 Jan 2006"),
		Net:      "no net saving",
		Jobs:     many(all.Jobs, "job"),
		Checks:   many(all.Checks, "check"),
		OfChecks: count(all.Skipped),
	}
	if all.NetSavedMS > 0 {
		v.Since.Net = clock(all.NetSavedMS) + " net"
	}
	if !all.Complete || all.UnverifiedDays > 0 || all.PendingDays > 0 {
		v.Gaps = gaps(all) + " Days from " + completeFrom.Format("2 Jan 2006") + " on are complete."
	}

	v.From = "The 30 days run from " + span(from, to) + ", UTC."
	if !noRecent {
		v.From = "From " + many(last.Jobs, "GitHub Actions job")
		if last.Projects != nil {
			v.From += " in " + plural(*last.Projects, "repository", "repositories")
		}
		// When counting began inside the 30 days, the launch says which days these are.
		if !v.Since.Same {
			v.From += ", " + span(from, to) + ", UTC"
		}
		v.From += "."
		v.Sum = added(last.Metrics)
	}
	if n := last.SkippedUnknown; n == 1 {
		v.Untimed = "1 stooped check had no recorded time and counts as no saving."
	} else if n > 1 {
		v.Untimed = count(n) + " stooped checks had no recorded time and count as no saving."
	}

	if last.Checks > 0 {
		v.Rows = append(v.Rows, row{
			Share: tenths(last.Skipped, last.Checks), Of: "of checks stooped", Width: width(last.Skipped, last.Checks),
			Out: count(last.Skipped) + " stooped", Ran: count(last.Checks-last.Skipped) + " ran",
			Note: many(last.Checks, "check") + " in all. " + count(last.JobsSkipping) + " of " + many(last.Jobs, "job") + " had a check stooped.",
		})
	}
	if last.Jobs > 0 {
		work, why := commandWork(last)
		if work != nil {
			v.Rows = append(v.Rows, *work)
		}
		v.Unmeasured = why
	}
	return v
}

// commandWork compares the work that would have run with the work that did, in the jobs that timed every
// command. Without any, it says why: no other figure stands in for the share.
func commandWork(w totals.Window) (*row, string) {
	k := w.Work
	if k == nil {
		return nil, "Command work is not available for these days."
	}
	covered := count(k.Jobs) + " of " + many(w.Jobs, "job")
	if k.Jobs == 0 {
		return nil, "Command work is not available for these days: " + covered + " had complete timings."
	}
	if k.BaselineMS == 0 {
		return nil, "There is no command work to compare for these days: the " + covered + " with complete timings recorded none."
	}
	// The work left out rounds down. What ran is the rest of the minutes shown, so the two add up.
	never := k.BaselineMS - k.WorkMS
	ran := minutes(k.BaselineMS) - minutes(never)
	return &row{
		Share: tenths(never, k.BaselineMS), Of: "of command work never ran", Width: width(never, k.BaselineMS),
		Out: clock(never) + " never ran", Ran: rest(ran, k.WorkMS) + " ran",
		Note: clock(k.BaselineMS) + " in all, from the " + covered + " with complete timings. Gross: Stoop’s own time is not taken off.",
	}, ""
}

// added sets out the net as a sum. Saved and net round down; Stoop's time is the difference between the
// minutes shown, never more than a minute from its own, so a reader who checks the sum finds it right.
func added(m totals.Metrics) *sum {
	net := minutes(m.NetSavedMS)
	s := &sum{Saved: clock(m.SavedMS), Own: rest(minutes(m.SavedMS)-net, m.OverheadMS), Net: clock(m.NetSavedMS)}
	if m.NetSavedMS < 0 {
		s.Net = "\u2212" + written(-net)
	}
	return s
}

func gaps(s totals.SinceWindow) string {
	var parts []string
	if n := s.UnverifiedDays; n > 0 {
		parts = append(parts, many(n, "day")+" could not be verified")
	}
	if n := s.PendingDays; n > 0 {
		verb := " are"
		if n == 1 {
			verb = " is"
		}
		parts = append(parts, many(n, "day")+verb+" still being recovered")
	}
	text := "The since-launch totals are incomplete"
	if len(parts) > 0 {
		text += ": " + strings.Join(parts, ", and ")
	}
	return text + "."
}

// estimated models the net time as electricity, its emissions and a car's. Two significant figures, since
// the averages behind them carry no more.
func estimated(netMS int64) *estimate {
	kwh := float64(netMS) / 3_600_000 * runnerWatts / 1000
	grams := kwh * gramsPerKWh
	e := &estimate{Electricity: about(kwh, 0.0001) + " kWh", Emissions: about(grams, 0.01) + " g"}
	if round(grams) >= 1000 {
		e.Emissions = about(grams/1000, 0) + " kg"
	}
	// The page already calls the distance rough.
	miles := strings.TrimPrefix(about(grams/gramsPerMile, 0.01), "about ")
	e.Miles = miles + " miles"
	if miles == "1" {
		e.Miles = "1 mile"
	}
	return e
}

func round(v float64) float64 {
	r, _ := strconv.ParseFloat(strconv.FormatFloat(v, 'g', 2, 64), 64)
	return r
}

// about never shows a positive figure as zero: one too small to show is under the least that is.
func about(v, least float64) string {
	if v < least {
		return "under " + strconv.FormatFloat(least, 'f', -1, 64)
	}
	whole, fraction, dotted := strings.Cut(strconv.FormatFloat(round(v), 'f', -1, 64), ".")
	n, _ := strconv.ParseInt(whole, 10, 64)
	if dotted {
		fraction = "." + fraction
	}
	return "about " + count(n) + fraction
}

// minutes rounds down, a loss included, so no saving is overstated.
func minutes(ms int64) int64 {
	m := ms / 60_000
	if ms%60_000 < 0 {
		m--
	}
	return m
}

// clock writes a time as the README badge does: whole minutes, or under 1m when there is less.
func clock(ms int64) string { return rest(minutes(ms), ms) }

// rest writes the minutes left for a time after another was taken from the same total.
func rest(m, ms int64) string {
	if m <= 0 && ms > 0 {
		return "under 1m"
	}
	return written(max(m, 0))
}

func written(m int64) string {
	var parts []string
	for _, p := range duration.Parts(m) {
		parts = append(parts, count(p.Value)+p.Unit)
	}
	return strings.Join(parts, ", ")
}

// headline is the figure in parts, spelled out, and the classes that size it: how many digits it has,
// and whether a comma hangs below them.
func headline(ms int64) (parts []part, long, fit string) {
	m := minutes(ms)
	if m == 0 {
		return []part{{"under 1", "m"}}, "under 1 minute", "d6"
	}
	var spelled []string
	digits, comma := 0, ""
	for _, p := range duration.Parts(m) {
		n := count(p.Value)
		parts = append(parts, part{n, p.Unit})
		spelled = append(spelled, many(p.Value, p.Word))
		digits += len(n) - strings.Count(n, ",")
		if len(parts) > 1 || strings.Contains(n, ",") {
			comma = " comma"
		}
	}
	return parts, strings.Join(spelled, ", "), fmt.Sprintf("d%d units%d%s", digits, len(parts), comma)
}

// tenths is a share rounded down to a tenth of a percent.
func tenths(part, whole int64) string {
	x := part * 1000 / whole
	return fmt.Sprintf("%d.%d%%", x/10, x%10)
}

// width is the same share for drawing. A positive one always leaves a sliver.
func width(part, whole int64) string {
	share := float64(part) / float64(whole) * 100
	if part > 0 {
		share = max(share, 0.4)
	}
	return strconv.FormatFloat(share, 'f', 2, 64) + "%"
}

func span(from, to time.Time) string {
	layout := "2 Jan 2006"
	if from.Year() == to.Year() {
		layout = "2 Jan"
	}
	return from.Format(layout) + " to " + to.Format("2 Jan 2006")
}

func many(n int64, word string) string { return plural(n, word, word+"s") }

func plural(n int64, one, others string) string {
	if n == 1 {
		return "1 " + one
	}
	return count(n) + " " + others
}

func count(n int64) string {
	text := strconv.FormatInt(n, 10)
	for i := len(text) - 3; i > 0; i -= 3 {
		text = text[:i] + "," + text[i:]
	}
	return text
}
