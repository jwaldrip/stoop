package hosted

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	reportPageSize   = 20
	reportGroupLimit = 8
	secondsPerDay    = 86400
)

type reportQuery struct {
	Source      string `json:"source"`
	Workflow    string `json:"workflow"`
	Q           string `json:"q"`
	Gaps        bool   `json:"gaps"`
	Interrupted bool   `json:"interrupted,omitempty"`
	Unpriced    bool   `json:"unpriced"`
	Sort        string `json:"sort"`
	Dir         string `json:"dir"`
	Page        int    `json:"-"`
	Overage     bool   `json:"-"`
	LegacyGaps  bool   `json:"-"`
	Project     bool   `json:"-"`
}

var errReportQuery = errors.New("invalid report query")

func pageQuery(r *http.Request, params url.Values, isJSON bool) (reportQuery, error) {
	if !isJSON && len(params) > 0 {
		// Shared links may include unrelated tracking parameters.
		// Keep the data API strict and validate recognized HTML filters.
		for key := range params {
			if !oneOf(key, "view", "before", "page", "source", "workflow", "gaps", "interrupted", "unpriced", "sort", "dir") {
				delete(params, key)
			}
		}
		if len(params) == 1 && len(params["before"]) == 1 && len(r.Header.Values("X-Stoop-Search")) == 0 {
			delete(params, "before")
		}
		r = &http.Request{URL: &url.URL{RawQuery: params.Encode()}, Header: r.Header}
	}
	return parseReportQuery(r)
}

func parseReportQuery(r *http.Request) (reportQuery, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return reportQuery{}, errReportQuery
	}
	q := reportQuery{Source: "all", Workflow: "all", Sort: "started", Dir: "desc", Page: 1}
	for key, list := range values {
		if len(list) != 1 {
			return reportQuery{}, errReportQuery
		}
		value := list[0]
		var valid bool
		switch key {
		case "view":
			valid = value == "report"
		case "page":
			q.Page, err = strconv.Atoi(value)
			valid = err == nil && q.Page > 0 && strconv.Itoa(q.Page) == value
		case "source":
			q.Source = value
			valid = oneOf(value, "all", "pull_request", "merge_queue", "branch", "tag", "other")
		case "workflow":
			q.Workflow = value
			valid = value == "all"
			if !valid {
				id, err := strconv.ParseInt(value, 10, 64)
				valid = err == nil && id > 0 && id <= maxSafeInteger && strconv.FormatInt(id, 10) == value
			}
		case "gaps", "interrupted", "unpriced":
			valid = value == "1" || value == "0"
			switch key {
			case "gaps":
				q.Gaps = value == "1"
			case "interrupted":
				q.Interrupted = value == "1"
			case "unpriced":
				q.Unpriced = value == "1"
			}
		case "sort":
			q.Sort = value
			valid = oneOf(value, "started", "saved", "cost")
		case "dir":
			q.Dir = value
			valid = oneOf(value, "asc", "desc")
		}
		if !valid {
			return reportQuery{}, errReportQuery
		}
	}
	// A search may contain a private branch name. Keep it out of URLs and
	// errors. The client uses encodeURIComponent, where '+' is not a space.
	search := r.Header.Values("X-Stoop-Search")
	if len(search) > 1 {
		return reportQuery{}, errReportQuery
	}
	if len(search) == 1 {
		q.Q, err = url.PathUnescape(search[0])
		if err != nil || !utf8.ValidString(q.Q) || utf8.RuneCountInString(q.Q) > 200 || strings.IndexFunc(q.Q, unicode.IsControl) >= 0 {
			return reportQuery{}, errReportQuery
		}
	}
	rates := r.Header.Values("X-Stoop-Rates")
	if len(rates) > 1 || (len(rates) == 1 && rates[0] != "overage") {
		return reportQuery{}, errReportQuery
	}
	if len(rates) == 1 {
		q.Overage = true
	}
	return q, nil
}

func reportLabelKey(run *Run) string {
	return strconv.FormatInt(run.ID, 10) + "/" + strconv.FormatInt(run.Attempt, 10)
}

// A nonzero numeric search can match either a run or a pull request. It
// can still match a SHA prefix or a branch substring on a different run.
type reportSearch struct {
	text string
	id   int64
}

func newReportSearch(raw string) reportSearch {
	text := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "#")
	s := reportSearch{text: text}
	if text != "" && text[0] >= '1' && text[0] <= '9' {
		if id, err := strconv.ParseInt(text, 10, 64); err == nil {
			s.id = id
		}
	}
	return s
}

func (s reportSearch) matches(run *Run, branch *string) bool {
	if s.text == "" || (s.id != 0 && (run.ID == s.id || (run.PRNumber != nil && *run.PRNumber == s.id))) {
		return true
	}
	// Stored SHAs are exactly 40 lowercase hexadecimal digits.
	if len(s.text) >= 4 && strings.HasPrefix(run.HeadSHA, s.text) {
		return true
	}
	return branch != nil && strings.Contains(strings.ToLower(*branch), s.text)
}

// A cancelled attempt with a partial record is incomplete, but the interruption alone is not an actionable gap.
// Unknown timings remain unknown and are kept out of the measured saving.
func (r *RunRecord) reportInterrupted() bool {
	s, t := &r.Savings, &r.Totals
	return r.Run.Conclusion == "cancelled" && t.Partial > 0 &&
		t.Unavailable+t.Pending+s.Unverified+s.Conflicts == 0
}

func (r *RunRecord) reportGap() bool {
	s, t := &r.Savings, &r.Totals
	return !r.reportInterrupted() && s.Unknown+s.Unverified+s.Conflicts+t.Partial+t.Unavailable+t.Pending > 0
}

func (r *RunRecord) reportMeasured() bool {
	return r.V == 2 && r.Comparison != nil && r.Comparison.Matched > 0
}

func (r *RunRecord) overageAdded() (int64, bool) {
	if !r.reportMeasured() || r.Cost == nil || r.Cost.Rates != "stoop-rates/2" || r.Breakdown == nil {
		return 0, false
	}
	var added int64
	var ok bool
	for _, row := range r.Breakdown.Classes {
		if rate, known := overageV2[row.Class]; known {
			added += row.RealizedMS*rate/60000 - row.USDMicros
			ok = true
		}
	}
	return added, ok
}

func (q reportQuery) matchesFilters(r *RunRecord) bool {
	if q.Source != "" && q.Source != "all" && r.Run.RefKind != q.Source {
		return false
	}
	if q.Workflow != "" && q.Workflow != "all" && strconv.FormatInt(r.Run.WorkflowID, 10) != q.Workflow {
		return false
	}
	return (!q.Gaps || r.reportGap() || (q.LegacyGaps && r.reportInterrupted())) && (!q.Interrupted || r.reportInterrupted()) &&
		(!q.Unpriced || (r.reportMeasured() && r.Cost.UnpricedMS > 0))
}

func reportChrono(a, b *Run) int {
	return cmp.Or(cmp.Compare(a.StartedAt, b.StartedAt), cmp.Compare(a.Attempt, b.Attempt), cmp.Compare(a.ID, b.ID))
}

// Unknown sorts below a measured zero, including a priced public runner
// whose recorded cost was zero. Ties on either figure are newest first.
func (q reportQuery) value(r *RunRecord) int64 {
	if !r.reportMeasured() {
		return -1
	}
	if q.Sort == "saved" {
		return r.Savings.RealizedMS
	}
	if r.Cost.PricedMS > 0 || (r.Savings.RealizedMS == 0 && r.Savings.Unknown == 0) {
		if q.Overage {
			added, _ := r.overageAdded()
			return r.Cost.USDMicros + added
		}
		return r.Cost.USDMicros
	}
	return -1
}

func (q reportQuery) compare(a, b *RunRecord) int {
	if q.Sort == "cost" || q.Sort == "saved" {
		order := cmp.Compare(q.value(a), q.value(b))
		if order == 0 {
			return -reportChrono(&a.Run, &b.Run)
		}
		if q.Dir == "asc" {
			return order
		}
		return -order
	}
	if q.Dir == "asc" {
		return reportChrono(&a.Run, &b.Run)
	}
	return -reportChrono(&a.Run, &b.Run)
}

type reportSummary struct {
	Today         int64             `json:"today"`
	Kept          int               `json:"kept"`
	Labeled       int               `json:"labeled"`
	Sources       map[string]int    `json:"sources"`
	Workflows     []reportWorkflow  `json:"workflows"`
	All           reportTotals      `json:"all"`
	Last30        reportTotals      `json:"last30"`
	Days          []*reportDay      `json:"days"`
	BySource      []*reportGroup    `json:"by_source"`
	ByWorkflow    []*reportGroup    `json:"by_workflow"`
	ByPR          []*reportGroup    `json:"by_pr"`
	ByBranch      []*reportGroup    `json:"by_branch"`
	GroupCounts   reportGroupCounts `json:"group_counts"`
	BadgeSnapshot *BadgeSnapshot    `json:"badge_snapshot"`
	BadgeLive     *bool             `json:"badge_live,omitempty"`
}

type reportWorkflow struct {
	ID   int64   `json:"id"`
	Name *string `json:"name"`
}

func (w reportWorkflow) label() string {
	if w.Name != nil {
		return strings.ToLower(*w.Name)
	}
	return "workflow " + strconv.FormatInt(w.ID, 10)
}

type reportDay struct {
	Day    int64        `json:"day"`
	Totals reportTotals `json:"totals"`
}

// Totals embeds the published job coverage, command counts and durations.
// Measured, unpaired and left partition the attempts, not the jobs.
type reportTotals struct {
	Totals
	Runs              int    `json:"runs"`
	Realized          int64  `json:"realized"`
	Planner           int64  `json:"planner"`
	Post              int64  `json:"post"`
	Projected         int64  `json:"projected"`
	Overlap           int64  `json:"overlap"`
	Unknown           int64  `json:"unknown"`
	Unverified        int64  `json:"unverified"`
	Conflicts         int64  `json:"conflicts"`
	First             *int64 `json:"first"`
	Last              *int64 `json:"last"`
	USD               int64  `json:"usd"`
	Priced            int64  `json:"priced"`
	Unpriced          int64  `json:"unpriced"`
	ProjectedUSD      int64  `json:"pusd"`
	ProjectedPriced   int64  `json:"ppriced"`
	ProjectedUnpriced int64  `json:"punpriced"`
	Gappy             int    `json:"gappy"`
	*InterruptionCounts
	UnpricedRuns    int            `json:"unpricedRuns"`
	Dark            int            `json:"dark"`
	Attention       int            `json:"attention"`
	Without         int64          `json:"without"`
	With            int64          `json:"with"`
	Matched         int64          `json:"matched"`
	Unmatched       int64          `json:"unmatched"`
	Measured        int            `json:"measured"`
	UnpairedRuns    int            `json:"unpairedRuns"`
	Left            int            `json:"left"`
	JobsRecorded    int            `json:"jobs_recorded"`
	Outcomes        JobOutcomes    `json:"outcomes"`
	Classes         []RateClass    `json:"classes"`
	LegacyPricedMS  int64          `json:"legacy_priced_ms"`
	LegacyUSDMicros int64          `json:"legacy_usd_micros"`
	Overage         *reportOverage `json:"overage,omitempty"`
	Shared          *int64         `json:"shared,omitempty"`
	NetMS           *int64         `json:"net_ms,omitempty"`
}

type reportOverage struct {
	Added   int64       `json:"added"`
	Classes []RateClass `json:"classes"`
}

// InterruptionCounts is opt-in on history/2. An older dashboard rejects
// unknown JSON keys, and includes incomplete cancellations in its gaps.
type InterruptionCounts struct {
	Interrupted        int   `json:"interrupted"`
	InterruptedUnknown int64 `json:"interrupted_unknown"`
}

func (q reportQuery) emptyTotals() reportTotals {
	t := reportTotals{Classes: []RateClass{}}
	if q.Project {
		t.Shared, t.NetMS = new(int64), new(int64)
	}
	if !q.LegacyGaps {
		t.InterruptionCounts = &InterruptionCounts{}
	}
	return t
}

func addRateClass(classes *[]RateClass, c RateClass) {
	// A class can have several historical rates. Sum the amounts already
	// rounded down by each publisher, never price the combined duration.
	i, found := slices.BinarySearchFunc(*classes, c, func(a, b RateClass) int {
		return cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.USDMicrosPerMinute, b.USDMicrosPerMinute))
	})
	if !found {
		*classes = slices.Insert(*classes, i, c)
		return
	}
	(*classes)[i].RealizedMS += c.RealizedMS
	(*classes)[i].USDMicros += c.USDMicros
}

func (t *reportTotals) add(r *RunRecord, project *projectRow, overage bool) {
	if project != nil {
		*t.Shared += project.Shared
		*t.NetMS += project.NetMS
	}
	at := r.Run.StartedAt
	if t.Runs == 0 {
		first, last := at, at
		t.First, t.Last = &first, &last
	} else {
		*t.First, *t.Last = min(*t.First, at), max(*t.Last, at)
	}
	t.Runs++
	j, s := &r.Totals, &r.Savings
	t.Jobs += j.Jobs
	t.Tracked += j.Tracked
	t.Partial += j.Partial
	t.Unavailable += j.Unavailable
	t.Untracked += j.Untracked
	t.NotRun += j.NotRun
	t.Pending += j.Pending
	t.Commands += j.Commands
	t.Skipped += j.Skipped
	t.Ran += j.Ran
	t.ExitedEarly += j.ExitedEarly
	t.Failed += j.Failed
	t.CommandMS += j.CommandMS
	t.LookupMS += j.LookupMS
	t.RunnerMS += j.RunnerMS
	t.Overlap += s.OverlapCommands
	t.Unknown += s.Unknown
	t.Unverified += s.Unverified
	t.Conflicts += s.Conflicts
	if b := r.Breakdown; b != nil {
		t.JobsRecorded++
		t.Outcomes.Full += b.Jobs.Full
		t.Outcomes.Stooped += b.Jobs.Stooped
		t.Outcomes.Mixed += b.Jobs.Mixed
		t.Outcomes.NotLaunched += b.Jobs.NotLaunched
		t.Outcomes.Other += b.Jobs.Other
	}

	// Historical projections are separate, even on runs with no comparison.
	t.Projected += s.ProjectedMS
	if r.V == 2 {
		t.ProjectedUSD += r.Cost.ProjectedUSDMicros
		t.ProjectedPriced += r.Cost.ProjectedPricedMS
		t.ProjectedUnpriced += r.Cost.ProjectedUnpricedMS
	} else {
		t.ProjectedUnpriced += s.ProjectedMS
	}
	gap := r.reportGap()
	if r.reportInterrupted() {
		if t.InterruptionCounts == nil {
			gap = true
		} else {
			t.Interrupted++
			t.InterruptedUnknown += s.Unknown
		}
	}
	if gap {
		t.Gappy++
		t.Attention++
	}
	if r.V != 2 || r.Comparison == nil {
		t.Left++
		return
	}
	c := r.Comparison
	t.Unmatched += c.Unmatched
	if c.Matched == 0 {
		t.UnpairedRuns++
		return
	}
	t.Measured++
	t.Matched += c.Matched
	t.Without += c.WithoutMS
	t.With += c.WithMS
	t.Realized += s.RealizedMS
	t.Planner += s.PlannerMS
	t.Post += s.PostLaunchMS
	t.USD += r.Cost.USDMicros
	t.Priced += r.Cost.PricedMS
	t.Unpriced += r.Cost.UnpricedMS
	if r.Cost.UnpricedMS > 0 {
		t.UnpricedRuns++
	}
	if project == nil && s.RealizedMS > 0 && r.Cost.PricedMS == 0 {
		t.Dark++
		if !gap {
			t.Attention++
		}
	}
	if r.Breakdown == nil {
		t.LegacyPricedMS += r.Cost.PricedMS
		t.LegacyUSDMicros += r.Cost.USDMicros
	} else {
		for _, class := range r.Breakdown.Classes {
			addRateClass(&t.Classes, class)
			if overage && r.Cost.Rates == "stoop-rates/2" {
				if rate, known := overageV2[class.Class]; known {
					usd := class.RealizedMS * rate / 60000
					if t.Overage == nil {
						t.Overage = &reportOverage{Classes: []RateClass{}}
					}
					t.Overage.Added += usd - class.USDMicros
					addRateClass(&t.Overage.Classes, RateClass{
						Class:              class.Class,
						USDMicrosPerMinute: rate,
						RealizedMS:         class.RealizedMS,
						USDMicros:          usd,
					})
				}
			}
		}
	}
}

type reportGroupCounts struct {
	Source   int `json:"source"`
	Workflow int `json:"workflow"`
	PR       int `json:"pr"`
	Branch   int `json:"branch"`
}

type reportGroup struct {
	Key          string `json:"key"`
	Runs         int    `json:"runs"`
	Realized     int64  `json:"realized"`
	Planner      int64  `json:"planner"`
	Projected    int64  `json:"projected"`
	Unknown      int64  `json:"unknown"`
	Last         int64  `json:"last"`
	Queue        int    `json:"queue"`
	USD          int64  `json:"usd"`
	Priced       int64  `json:"priced"`
	Measured     int    `json:"measured"`
	OverageAdded *int64 `json:"overage_added,omitempty"`
}

type reportGroups[K string | int64] map[K]*reportGroup

func (groups reportGroups[K]) add(key K, r *RunRecord, added int64, hasOverage bool) {
	g := groups[key]
	if g == nil {
		g = &reportGroup{Key: fmt.Sprint(key)}
		groups[key] = g
	}
	g.Runs++
	g.Last = max(g.Last, r.Run.StartedAt)
	g.Projected += r.Savings.ProjectedMS
	g.Unknown += r.Savings.Unknown
	if r.Run.RefKind == "merge_queue" {
		g.Queue++
	}
	if r.reportMeasured() {
		g.Measured++
		g.Realized += r.Savings.RealizedMS
		g.Planner += r.Savings.PlannerMS
		g.USD += r.Cost.USDMicros
		g.Priced += r.Cost.PricedMS
		if hasOverage {
			if g.OverageAdded == nil {
				g.OverageAdded = new(int64)
			}
			*g.OverageAdded += added
		}
	}
}

func (g *reportGroup) rank() int64 {
	if g.Measured == 0 {
		return -1
	}
	return g.Realized
}

func compareReportGroups(a, b *reportGroup) int {
	return cmp.Or(cmp.Compare(b.rank(), a.rank()), cmp.Compare(b.Runs, a.Runs), cmp.Compare(b.Last, a.Last), cmp.Compare(a.Key, b.Key))
}

func (groups reportGroups[K]) top() []*reportGroup {
	// Keep only the visible ranking even if every attempt is a different PR.
	top := make([]*reportGroup, 0, min(len(groups), reportGroupLimit))
	for _, group := range groups {
		i, _ := slices.BinarySearchFunc(top, group, compareReportGroups)
		if i < reportGroupLimit {
			if len(top) == reportGroupLimit {
				top = top[:reportGroupLimit-1]
			}
			top = slices.Insert(top, i, group)
		}
	}
	return top
}

func summarize(records []RunRecord, live map[string]labels, query reportQuery, now time.Time) (reportSummary, []RunRecord, int, int) {
	return summarizeRows(records, live, query, now, func(r *RunRecord) (*RunRecord, *projectRow) { return r, nil })
}

// Keep the real project key and its additional counters beside the record
// through filtering and pagination, without copying the entire history.
func summarizeRows[T any](records []T, live map[string]labels, query reportQuery, now time.Time, record func(*T) (*RunRecord, *projectRow)) (summary reportSummary, selected []T, page, pages int) {
	summary = reportSummary{
		Today: now.UTC().Unix() / secondsPerDay,
		Kept:  len(records), Sources: make(map[string]int), Days: []*reportDay{},
		All: query.emptyTotals(), Last30: query.emptyTotals(),
	}
	workflows := make(map[int64]*Run)
	var badgeRun *Run
	days := make(map[int64]*reportDay)
	bySource, byBranch := reportGroups[string]{}, reportGroups[string]{}
	byWorkflow, byPR := reportGroups[int64]{}, reportGroups[int64]{}
	search := newReportSearch(query.Q)
	if query.Project {
		search = newReportSearch(strings.TrimPrefix(strings.TrimSpace(query.Q), "!"))
	}
	matches := make([]*T, 0, len(records))
	for i := range records {
		r, project := record(&records[i])
		run := &r.Run
		var l labels
		if project != nil {
			l.Branch = project.Branch
		} else if len(live) != 0 {
			l = live[reportLabelKey(run)]
		}
		// Filter choices and the newest repository-wide badge reading never
		// depend on the active filter, page, sort order or storage order.
		summary.Sources[run.RefKind]++
		if project == nil {
			previous, seen := workflows[run.WorkflowID]
			if l.Workflow != nil && (previous == nil || reportChrono(run, previous) > 0) {
				workflows[run.WorkflowID] = run
			} else if !seen {
				workflows[run.WorkflowID] = nil
			}
		}
		if b := r.BadgeSnapshot; b != nil {
			best := summary.BadgeSnapshot
			if best == nil || b.AsOf > best.AsOf || (b.AsOf == best.AsOf && reportChrono(run, badgeRun) > 0) {
				summary.BadgeSnapshot, badgeRun = b, run
			}
		}
		if !query.matchesFilters(r) {
			continue
		}
		if project != nil {
			if !search.matchesProject(project) {
				continue
			}
		} else if !search.matches(run, l.Branch) {
			continue
		}
		matches = append(matches, &records[i])
		summary.All.add(r, project, query.Overage)
		day := run.StartedAt / secondsPerDay
		if day >= summary.Today-29 && day <= summary.Today {
			summary.Last30.add(r, project, query.Overage)
		}
		d := days[day]
		if d == nil {
			d = &reportDay{Day: day, Totals: query.emptyTotals()}
			days[day] = d
			summary.Days = append(summary.Days, d)
		}
		d.Totals.add(r, project, query.Overage)
		var added int64
		var hasOverage bool
		if query.Overage {
			added, hasOverage = r.overageAdded()
		}
		bySource.add(run.RefKind, r, added, hasOverage)
		if project == nil {
			byWorkflow.add(run.WorkflowID, r, added, hasOverage)
		}
		if run.PRNumber != nil {
			byPR.add(*run.PRNumber, r, added, hasOverage)
		}
		if l.Branch != nil && *l.Branch != "" {
			summary.Labeled++
			if run.RefKind == "branch" {
				byBranch.add(*l.Branch, r, added, hasOverage)
			}
		}
	}
	summary.Workflows = make([]reportWorkflow, 0, len(workflows))
	for id, run := range workflows {
		var name *string
		if run != nil {
			name = live[reportLabelKey(run)].Workflow
		}
		summary.Workflows = append(summary.Workflows, reportWorkflow{ID: id, Name: name})
	}
	slices.SortFunc(summary.Workflows, func(a, b reportWorkflow) int {
		return cmp.Or(cmp.Compare(a.label(), b.label()), cmp.Compare(a.ID, b.ID))
	})
	slices.SortFunc(summary.Days, func(a, b *reportDay) int { return cmp.Compare(a.Day, b.Day) })
	summary.GroupCounts = reportGroupCounts{Source: len(bySource), Workflow: len(byWorkflow), PR: len(byPR), Branch: len(byBranch)}
	summary.BySource, summary.ByWorkflow = bySource.top(), byWorkflow.top()
	summary.ByPR, summary.ByBranch = byPR.top(), byBranch.top()

	// Only sort pointers. Projections are shared with the store, and only
	// the requested page needs to be copied out for command hydration.
	slices.SortFunc(matches, func(a, b *T) int {
		ra, pa := record(a)
		rb, pb := record(b)
		order := query.compare(ra, rb)
		if order == 0 && pa != nil {
			return cmp.Compare(pa.Key, pb.Key)
		}
		return order
	})
	pages = max(1, (len(matches)+reportPageSize-1)/reportPageSize)
	page = min(max(query.Page, 1), pages)
	start := (page - 1) * reportPageSize
	window := matches[start:min(start+reportPageSize, len(matches))]
	selected = make([]T, len(window))
	for i, r := range window {
		selected[i] = *r
	}
	return summary, selected, page, pages
}
