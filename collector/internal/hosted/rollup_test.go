package hosted

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseReportQuery(t *testing.T) {
	r := httptest.NewRequest("GET", "/example/widgets", nil)
	defaults := reportQuery{Source: "all", Workflow: "all", Sort: "started", Dir: "desc", Page: 1}
	if q, err := parseReportQuery(r); err != nil || q != defaults {
		t.Fatalf("initial HTML query: %+v, %v", q, err)
	}
	r.URL.RawQuery = "view=report&page=2&source=merge_queue&workflow=123&sort=cost&dir=asc&gaps=1&interrupted=1&unpriced=1"
	r.Header.Set("X-Stoop-Search", "%23Test%2FOne%2BTwo%20%C3%A9")
	want := reportQuery{Source: "merge_queue", Workflow: "123", Q: "#Test/One+Two é", Gaps: true, Interrupted: true, Unpriced: true, Sort: "cost", Dir: "asc", Page: 2}
	if q, err := parseReportQuery(r); err != nil || q != want {
		t.Fatalf("filtered report: %+v, %v", q, err)
	} else if encoded, err := json.Marshal(q); err != nil || !strings.Contains(string(encoded), `"interrupted":true`) {
		t.Fatalf("interrupted filter absent on the wire: %s, %v", encoded, err)
	}
	r.Header.Del("X-Stoop-Search")
	for _, raw := range []string{
		"view=other", "view=report&view=report", "before=abcd", "other=1", "q=branch", "source=%XX", "source=push", "source=", "source=tag&source=tag",
		"workflow=-2", "workflow=0", "workflow=9007199254740992", "workflow=1.5", "page=0", "page=-1", "page=%2B2", "page=abc", "page=9999999999999999999999",
		"gaps=yes", "interrupted=yes", "interrupted=2", "interrupted=1&interrupted=0", "unpriced=2", "sort=jobs", "dir=ascending", "dir=asc&dir=desc",
	} {
		r.URL.RawQuery = raw
		if _, err := parseReportQuery(r); err == nil {
			t.Errorf("accepted invalid query %q", raw)
		}
	}
	r.URL.RawQuery = "view=report&interrupted=0"
	if q, err := parseReportQuery(r); err != nil || q != defaults {
		t.Fatalf("false interrupted filter: %+v, %v", q, err)
	}
	r.URL.RawQuery = "view=report"
	r.Header.Set("X-Stoop-Search", strings.Repeat("%C3%A9", 200))
	if q, err := parseReportQuery(r); err != nil || q.Q != strings.Repeat("é", 200) {
		t.Fatalf("200-character search: %+v, %v", q, err)
	}
	for _, search := range [][]string{{"one", "two"}, {"%ZZ"}, {"%FF"}, {"%00"}, {strings.Repeat("x", 201)}} {
		r.Header["X-Stoop-Search"] = search
		if _, err := parseReportQuery(r); err == nil {
			t.Errorf("accepted invalid search header %q", search)
		}
	}
	r.Header.Del("X-Stoop-Search")
	r.Header.Set("X-Stoop-Rates", "overage")
	q, err := parseReportQuery(r)
	if err != nil || !q.Overage {
		t.Fatalf("overage header: %+v, %v", q, err)
	}
	rawQuery, err := json.Marshal(q)
	if err != nil || strings.Contains(string(rawQuery), "overage") || strings.Contains(string(rawQuery), "interrupted") {
		t.Fatalf("query leaked overage or a false interrupted flag on the wire: %s, %v", rawQuery, err)
	}
	for _, rates := range [][]string{{"overage", "overage"}, {"prepaid"}, {""}} {
		r.Header["X-Stoop-Rates"] = rates
		if _, err := parseReportQuery(r); err == nil {
			t.Errorf("accepted invalid rates header %q", rates)
		}
	}
}

// A measured zero, with one command that ran in full. Individual tests
// change the evidence rather than deriving a run's outcome from its time.
func rollupRecord(id, started int64) RunRecord {
	return RunRecord{
		V: 2, Mode: "private",
		Run: Run{
			ID: id, Attempt: 1, WorkflowID: 11, HeadSHA: strings.Repeat("ab", 20), Event: "push", RefKind: "branch",
			StartedAt: started, UpdatedAt: started + 100, Conclusion: "success",
		},
		Totals:     Totals{Jobs: 1, Tracked: 1, Commands: 1, Ran: 1},
		Comparison: &Comparison{WithoutMS: 200, WithMS: 200, Matched: 1},
		Cost:       &Cost{Rates: "stoop-rates/1"},
	}
}

func TestReportSummaryMeasurementCoverage(t *testing.T) {
	old := rollupRecord(1, 1001)
	old.V, old.Cost, old.Comparison = 1, nil, nil
	old.Totals = Totals{Jobs: 1, Partial: 1, Commands: 1, Failed: 1, CommandMS: 10, LookupMS: 11, RunnerMS: 12}
	old.Savings = Savings{RealizedMS: 800000, PlannerMS: 800000, ProjectedMS: 1000, OverlapCommands: 2}
	missing := rollupRecord(2, 1002)
	missing.Comparison = nil
	missing.Totals = Totals{Jobs: 2, Unavailable: 1, Untracked: 1}
	missing.Savings = Savings{RealizedMS: 60000, PlannerMS: 60000, ProjectedMS: 100}
	missing.Cost = &Cost{Rates: "stoop-rates/1", UnpricedMS: 60000, ProjectedPricedMS: 90, ProjectedUnpricedMS: 10, ProjectedUSDMicros: 9}
	unpaired := rollupRecord(3, 1003)
	unpaired.Comparison = &Comparison{Unmatched: 4}
	unpaired.Totals = Totals{Jobs: 1, Pending: 1, Commands: 4}
	unpaired.Savings.Unknown = 4
	unpaired.Cost.Rates = "stoop-rates/2"
	unpaired.Breakdown = &Breakdown{Jobs: JobOutcomes{Other: 1}}
	zero := rollupRecord(4, 1004)
	zero.Cost.Rates = "stoop-rates/2"
	zero.Breakdown = &Breakdown{Jobs: JobOutcomes{Full: 1}}
	partial := rollupRecord(5, 1005)
	partial.Comparison = &Comparison{Matched: 3, Unmatched: 1, WithoutMS: 150000, WithMS: 30000}
	partial.Cost = &Cost{Rates: "stoop-rates/1", PricedMS: 60000, UnpricedMS: 60000, USDMicros: 6000}
	partial.Savings = Savings{RealizedMS: 120000, PlannerMS: 90000, PostLaunchMS: 30000}
	partial.Totals = Totals{Jobs: 3, Tracked: 2, NotRun: 1, Commands: 4, Skipped: 2, Ran: 1, ExitedEarly: 1, CommandMS: 20, LookupMS: 21, RunnerMS: 22}
	dark := rollupRecord(6, 1006)
	dark.Comparison = &Comparison{Matched: 1, WithoutMS: 7000}
	dark.Cost.UnpricedMS = 7000
	dark.Savings = Savings{RealizedMS: 7000, PostLaunchMS: 7000, Unknown: 1, Unverified: 2, Conflicts: 3}
	dark.Totals = Totals{Jobs: 1, Tracked: 1, Commands: 2, Skipped: 1}

	records := []RunRecord{partial, old, zero, dark, missing, unpaired}
	now := time.Unix(1800, 0)
	summary, _, _, _ := summarize(records, nil, reportQuery{}, now)
	want := reportTotals{
		Totals: Totals{
			Jobs: 9, Tracked: 4, Partial: 1, Unavailable: 1, Untracked: 1, NotRun: 1, Pending: 1,
			Commands: 12, Skipped: 3, Ran: 2, ExitedEarly: 1, Failed: 1, CommandMS: 30, LookupMS: 32, RunnerMS: 34,
		},
		Runs: 6, Measured: 3, UnpairedRuns: 1, Left: 2, First: &old.Run.StartedAt, Last: &dark.Run.StartedAt,
		Matched: 5, Unmatched: 5, Without: 157200, With: 30200, Realized: 127000, Planner: 90000, Post: 37000,
		Projected: 1100, ProjectedUSD: 9, ProjectedPriced: 90, ProjectedUnpriced: 1010,
		USD: 6000, Priced: 60000, Unpriced: 67000, UnpricedRuns: 2, LegacyPricedMS: 60000, LegacyUSDMicros: 6000,
		Gappy: 4, Dark: 1, Attention: 4, Unknown: 5, Unverified: 2, Conflicts: 3, Overlap: 2,
		InterruptionCounts: &InterruptionCounts{},
		JobsRecorded:       2, Outcomes: JobOutcomes{Full: 1, Other: 1}, Classes: []RateClass{},
	}
	if !reflect.DeepEqual(summary.All, want) || !reflect.DeepEqual(summary.Last30, want) || len(summary.Days) != 1 || !reflect.DeepEqual(summary.Days[0].Totals, want) {
		t.Fatalf("expected only paired timings, but all evidence and job counts: %+v", summary)
	}
	if got := *summary.BySource[0]; got != (reportGroup{Key: "branch", Runs: 6, Measured: 3, Realized: 127000, Planner: 90000, Projected: 1100, Unknown: 5, Last: 1006, USD: 6000, Priced: 60000}) {
		t.Fatalf("source split: %+v", got)
	}
	_, selected, _, _ := summarize(records, nil, reportQuery{Unpriced: true}, now)
	if len(selected) != 2 || selected[0].Run.ID != 6 || selected[1].Run.ID != 5 {
		t.Fatalf("unpriced filter must exclude uncompared time: %+v", selected)
	}
}

func TestReportGapsIncludeUnreadJobsAndEvidenceFailures(t *testing.T) {
	records := make([]RunRecord, 8)
	for i := range records {
		records[i] = rollupRecord(int64(i+1), int64(i))
	}
	records[0].Totals = Totals{Jobs: 1, Partial: 1}
	records[1].Totals = Totals{Jobs: 1, Pending: 1}
	records[2].Totals = Totals{Jobs: 1, Unavailable: 1}
	records[3].Savings.Unknown = 1
	records[4].Savings.Unverified = 1
	records[5].Savings.Conflicts = 1
	records[6].Totals = Totals{Jobs: 1, Untracked: 1}
	records[7].Totals = Totals{Jobs: 1, NotRun: 1}
	s, _, _, _ := summarize(records, nil, reportQuery{Gaps: true}, time.Unix(1800, 0))
	if s.All.Runs != 6 || s.All.Gappy != 6 || s.All.Attention != 6 || s.All.Untracked != 0 || s.All.NotRun != 0 {
		t.Fatalf("gap filter: %+v", s.All)
	}
}

func TestReportInterruptedAndActionableGaps(t *testing.T) {
	var records []RunRecord
	for i := range 120 {
		r := rollupRecord(int64(i+1), int64(i+1))
		r.Run.Conclusion = "cancelled"
		r.Totals = Totals{Jobs: 1, Partial: 1}
		r.Comparison = nil
		if i%2 == 0 {
			r.Savings.Unknown = 1
		}
		records = append(records, r)
	}
	action := rollupRecord(121, 121)
	action.Run.Conclusion = "cancelled"
	action.Totals = Totals{Jobs: 4, Partial: 1, Unavailable: 3}
	action.Savings.Unverified = 1
	records = append(records, action)
	s, rows, page, pages := summarize(records, nil, reportQuery{}, time.Unix(1800, 0))
	if s.All.Runs != 121 || s.All.Interrupted != 120 || s.All.InterruptedUnknown != 60 ||
		s.All.Gappy != 1 || s.All.Attention != 1 || s.All.Realized != 0 ||
		len(rows) != 20 || page != 1 || pages != 7 || s.Days[0].Totals.Interrupted != 120 {
		t.Fatalf("interrupted cohort: totals=%+v page=%d/%d rows=%d", s.All, page, pages, len(rows))
	}
	filtered, rows, _, _ := summarize(records, nil, reportQuery{Gaps: true}, time.Unix(1800, 0))
	if filtered.All.Runs != 1 || filtered.All.Interrupted != 0 || len(rows) != 1 || rows[0].Run.ID != 121 {
		t.Fatalf("actionable filter: totals=%+v rows=%+v", filtered.All, rows)
	}
	interrupted, rows, page, pages := summarize(records, nil, reportQuery{Interrupted: true, Page: 2}, time.Unix(1800, 0))
	if interrupted.All.Runs != 120 || interrupted.All.Interrupted != 120 || interrupted.All.Gappy != 0 ||
		interrupted.All.InterruptedUnknown != 60 || len(rows) != 20 || page != 2 || pages != 6 {
		t.Fatalf("interrupted page: totals=%+v page=%d/%d rows=%d", interrupted.All, page, pages, len(rows))
	}
	for _, row := range rows {
		if !row.reportInterrupted() || row.Run.ID == 121 {
			t.Fatalf("non-interrupted attempt in interrupted page: %+v", row.Run)
		}
	}
	none, rows, _, _ := summarize(records, nil, reportQuery{Interrupted: true, Gaps: true}, time.Unix(1800, 0))
	if none.All.Runs != 0 || len(rows) != 0 {
		t.Fatalf("combined filters must intersect: totals=%+v rows=%+v", none.All, rows)
	}

	for _, tc := range []struct {
		name                     string
		modify                   func(*RunRecord)
		wantInterrupted, wantGap bool
	}{
		{"cancelled partial", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Totals.Partial = 1 }, true, false},
		{"cancelled partial and unknown", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Totals.Partial = 1; r.Savings.Unknown = 1 }, true, false},
		{"cancelled unknown alone", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Savings.Unknown = 1 }, false, true},
		{"cancelled unavailable", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Totals.Partial = 1; r.Totals.Unavailable = 1 }, false, true},
		{"cancelled pending", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Totals.Partial = 1; r.Totals.Pending = 1 }, false, true},
		{"cancelled unverified", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Totals.Partial = 1; r.Savings.Unverified = 1 }, false, true},
		{"cancelled conflict", func(r *RunRecord) { r.Run.Conclusion = "cancelled"; r.Totals.Partial = 1; r.Savings.Conflicts = 1 }, false, true},
		{"success partial", func(r *RunRecord) { r.Totals.Partial = 1 }, false, true},
		{"failure partial", func(r *RunRecord) { r.Run.Conclusion = "failure"; r.Totals.Partial = 1 }, false, true},
		{"success complete", func(r *RunRecord) {}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rollupRecord(1, 1)
			tc.modify(&r)
			if r.reportInterrupted() != tc.wantInterrupted || r.reportGap() != tc.wantGap {
				t.Fatalf("interrupted=%t gap=%t", r.reportInterrupted(), r.reportGap())
			}
		})
	}
	// An interrupted attempt with unpriced measured savings still needs attention for pricing, once.
	dark := rollupRecord(122, 122)
	dark.Run.Conclusion = "cancelled"
	dark.Totals.Partial = 1
	dark.Comparison = &Comparison{Matched: 1, WithoutMS: 100}
	dark.Savings.RealizedMS = 100
	dark.Savings.PostLaunchMS = 100
	dark.Cost.UnpricedMS = 100
	s, _, _, _ = summarize([]RunRecord{dark, action}, nil, reportQuery{}, time.Unix(1800, 0))
	if s.All.Interrupted != 1 || s.All.Gappy != 1 || s.All.Dark != 1 || s.All.Attention != 2 || s.All.Realized != 100 {
		t.Fatalf("interruption and unpriced union: %+v", s.All)
	}
}

func TestReportRatesSumPublishedMicros(t *testing.T) {
	records := []RunRecord{rollupRecord(1, 1001), rollupRecord(2, 1002)}
	for i := range records {
		r := &records[i]
		r.Totals = Totals{Jobs: 4, Tracked: 3, NotRun: 1, Commands: 4, Ran: 2, Skipped: 2}
		r.Savings = Savings{RealizedMS: 75, PlannerMS: 45, PostLaunchMS: 30}
		r.Comparison = &Comparison{Matched: 4, WithoutMS: 200, WithMS: 125}
		r.Cost = &Cost{Rates: "stoop-rates/2", USDMicros: 1 + int64(i)*3, PricedMS: 75}
		r.Breakdown = &Breakdown{
			Jobs: JobOutcomes{Full: 1, Stooped: 1, Mixed: 1, NotLaunched: 1},
			Classes: []RateClass{
				{Class: "github-linux-x64", USDMicrosPerMinute: int64(i) * 6000, RealizedMS: 30, USDMicros: int64(i) * 3},
				{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 45, USDMicros: 1},
			},
		}
	}
	summary, _, _, _ := summarize(records, nil, reportQuery{}, time.Unix(1800, 0))
	want := []RateClass{
		{Class: "github-linux-x64", RealizedMS: 30},
		{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 30, USDMicros: 3},
		// Two separately rounded amounts of 1.5 micros are 2, not 3.
		{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 90, USDMicros: 2},
	}
	got := summary.All
	if !slices.Equal(got.Classes, want) || got.USD != 5 || got.Priced != 150 || got.LegacyPricedMS != 0 || got.LegacyUSDMicros != 0 {
		t.Fatalf("class coverage or rates: %+v", got)
	}
	if got.JobsRecorded != 2 || got.Outcomes != (JobOutcomes{Full: 2, Stooped: 2, Mixed: 2, NotLaunched: 2}) {
		t.Fatalf("job outcomes: %+v", got)
	}
}

func TestReportFiltersBeforePaging(t *testing.T) {
	var records []RunRecord
	pr, otherPR := int64(42), int64(43)
	for i := int64(29); i >= 1; i-- {
		r := rollupRecord(5000+i, 1000+i)
		r.Run.RefKind, r.Run.Event, r.Run.PRNumber = "pull_request", "pull_request", &pr
		r.Savings = Savings{PlannerMS: i*60 + 100, RealizedMS: i*60 + 100, Unverified: 1}
		r.Comparison.WithoutMS += r.Savings.RealizedMS
		r.Cost.PricedMS, r.Cost.UnpricedMS, r.Cost.USDMicros = i*60, 100, i
		switch i {
		case 24:
			r.Run.RefKind, r.Run.Event = "merge_queue", "merge_group"
		case 25:
			r.Run.WorkflowID = 12
		case 26:
			r.Run.PRNumber = &otherPR
		case 27:
			r.Savings.Unverified = 0
		case 28:
			r.Cost.PricedMS, r.Cost.UnpricedMS = r.Savings.RealizedMS, 0
		case 29:
			r.Comparison = nil
		}
		if i >= 28 {
			r.BadgeSnapshot = &BadgeSnapshot{AsOf: 2000, Jobs: i, NetSavedMS: i * 1000}
		}
		records = append(records, r)
	}
	prior, current, branch := "Build", "CI", "topic"
	live := map[string]labels{"5001/1": {Workflow: &prior, Branch: &branch}, "5024/1": {Workflow: &current}}
	q := reportQuery{Source: "pull_request", Workflow: "11", Gaps: true, Unpriced: true, Q: " #42 ", Sort: "cost", Dir: "asc", Page: 2}
	now := time.Unix(1800, 0)
	s, rows, page, pages := summarize(records, live, q, now)
	if page != 2 || pages != 2 || len(rows) != 3 || rows[0].Run.ID != 5021 || rows[1].Run.ID != 5022 || rows[2].Run.ID != 5023 {
		t.Fatalf("page %d of %d: %+v", page, pages, rows)
	}
	if s.All.Runs != 23 || s.All.USD != 276 || s.All.Realized != 18860 || s.Last30.Runs != 23 || len(s.Days) != 1 || s.Days[0].Totals.USD != 276 {
		t.Fatalf("filtered totals: %+v", s)
	}
	if s.Kept != 29 || s.Sources["pull_request"] != 28 || s.Sources["merge_queue"] != 1 || s.Labeled != 1 ||
		!reflect.DeepEqual(s.Workflows, []reportWorkflow{{ID: 11, Name: &current}, {ID: 12}}) ||
		s.BadgeSnapshot == nil || *s.BadgeSnapshot != (BadgeSnapshot{AsOf: 2000, Jobs: 29, NetSavedMS: 29000}) {
		t.Fatalf("unfiltered options and latest badge, filtered labels: %+v", s)
	}
	if s.GroupCounts != (reportGroupCounts{Source: 1, Workflow: 1, PR: 1}) || s.ByPR[0].Key != "42" || s.ByPR[0].Runs != 23 || s.ByWorkflow[0].Key != "11" {
		t.Fatalf("filtered groups: %+v", s)
	}
	q.Page = 1
	first, rows, page, _ := summarize(records, live, q, now)
	if page != 1 || len(rows) != 20 || rows[0].Run.ID != 5001 || rows[19].Run.ID != 5020 || !reflect.DeepEqual(first, s) {
		t.Fatalf("first page did not retain the same totals: %+v", first)
	}
	q.Page = 999
	_, rows, page, pages = summarize(records, live, q, now)
	if page != 2 || pages != 2 || len(rows) != 3 || records[0].Run.ID != 5029 || records[28].Run.ID != 5001 {
		t.Fatal("out-of-range page did not clamp, or paging reordered shared attempts")
	}
}

func TestReportUTCStartDates(t *testing.T) {
	now := time.Date(2026, 1, 31, 23, 0, 0, 0, time.FixedZone("west", -7*3600)) // Feb 1 UTC.
	first := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC).Unix()
	after := time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC).Unix()
	records := []RunRecord{rollupRecord(1, after), rollupRecord(2, first-1), rollupRecord(3, after-1), rollupRecord(4, first)}
	s, _, _, _ := summarize(records, nil, reportQuery{}, now)
	if s.Today != after/86400-1 || s.All.Runs != 4 || s.Last30.Runs != 2 || *s.Last30.First != first || *s.Last30.Last != after-1 {
		t.Fatalf("last 30 UTC dates, inclusive of today: %+v", s.Last30)
	}
	if len(s.Days) != 4 || s.Days[0].Day != first/86400-1 || s.Days[1].Day != first/86400 || s.Days[2].Day != after/86400-1 || s.Days[3].Day != after/86400 {
		t.Fatalf("not ordered by UTC start date: %+v", s.Days)
	}
}

func TestReportSortTiesAndUnknowns(t *testing.T) {
	var records []RunRecord
	for id := int64(1); id <= 6; id++ {
		r := rollupRecord(id, 100)
		switch id {
		case 1:
			r.Run.Attempt = 2
		case 2:
			r.Savings.Unknown = 1
		case 3:
			r.V, r.Cost, r.Comparison = 1, nil, nil
			r.Savings = Savings{PlannerMS: 9000, RealizedMS: 9000}
		case 4:
			r.Savings = Savings{PlannerMS: 120, RealizedMS: 120}
			r.Comparison.WithoutMS += 120
			r.Cost.UnpricedMS = 120
		case 5, 6:
			r.Run.StartedAt = 101
			r.Savings = Savings{PlannerMS: 60, RealizedMS: 60}
			r.Comparison.WithoutMS += 60
			r.Cost.PricedMS, r.Cost.USDMicros = 60, (id-5)*4
		}
		records = append(records, r)
	}
	for _, tc := range []struct {
		sort, dir string
		want      []int64
	}{
		{"started", "asc", []int64{2, 3, 4, 1, 5, 6}},
		{"started", "desc", []int64{6, 5, 1, 4, 3, 2}},
		{"saved", "asc", []int64{3, 1, 2, 6, 5, 4}},
		{"saved", "desc", []int64{4, 6, 5, 1, 2, 3}},
		{"cost", "asc", []int64{4, 3, 2, 5, 1, 6}},
		{"cost", "desc", []int64{6, 5, 1, 4, 3, 2}},
	} {
		_, rows, _, _ := summarize(records, nil, reportQuery{Sort: tc.sort, Dir: tc.dir}, time.Unix(1800, 0))
		var got []int64
		for i := range rows {
			got = append(got, rows[i].Run.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s %s: got %v, want %v", tc.sort, tc.dir, got, tc.want)
		}
	}
}

func TestReportBranchSearchAndTopGroups(t *testing.T) {
	var records []RunRecord
	live := map[string]labels{}
	for i, letter := range "abcdefghij" {
		r := rollupRecord(int64(101+i), 1000)
		if i == 0 {
			r.Comparison = nil // No measurement must rank below a measured zero.
		}
		branch := "Topic/" + string(letter)
		live[reportLabelKey(&r.Run)] = labels{Branch: &branch}
		records = append(records, r)
	}
	pr, label := int64(42), "Topic/queue"
	pull, queue := rollupRecord(201, 1001), rollupRecord(202, 1002)
	pull.Run.RefKind, pull.Run.PRNumber = "pull_request", &pr
	queue.Run.RefKind, queue.Run.PRNumber = "merge_queue", &pr
	live["202/1"] = labels{Branch: &label}
	records = append(records, pull, queue, rollupRecord(203, 1003))
	now := time.Unix(1800, 0)
	s, _, _, _ := summarize(records, live, reportQuery{}, now)
	if s.Labeled != 11 || s.GroupCounts.Branch != 10 || len(s.ByBranch) != 8 || s.ByBranch[0].Key != "Topic/b" || s.ByBranch[7].Key != "Topic/i" {
		t.Fatalf("expected eight known, measured push groups in key order: %+v", s)
	}
	if len(s.ByPR) != 1 || s.ByPR[0].Key != "42" || s.ByPR[0].Queue != 1 || s.ByPR[0].Runs != 2 {
		t.Fatalf("pull request and queue should share a group: %+v", s.ByPR)
	}
	for query, count := range map[string]int{"pIC/B": 1, "topic/": 11, " #42 ": 2, "203": 1, "AbAB": 13, "aba": 0, "0101": 0} {
		got, _, _, _ := summarize(records, live, reportQuery{Q: query}, now)
		if got.All.Runs != count {
			t.Errorf("search %q matched %d attempts, want %d", query, got.All.Runs, count)
		}
	}
}

func TestReportEmptyResultIsOnePageWithoutMeasurements(t *testing.T) {
	s, rows, page, pages := summarize(nil, nil, reportQuery{Page: 2}, time.Unix(1800, 0))
	if rows == nil || len(rows) != 0 || page != 1 || pages != 1 {
		t.Fatalf("empty page %d of %d: %#v", page, pages, rows)
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"days", "workflows", "by_source", "by_workflow", "by_pr", "by_branch"} {
		if !reflect.DeepEqual(wire[name], []any{}) {
			t.Errorf("%s is not an empty array: %#v", name, wire[name])
		}
	}
	if !reflect.DeepEqual(wire["sources"], map[string]any{}) || wire["badge_snapshot"] != nil {
		t.Errorf("empty metadata: %s", data)
	}
	for _, name := range []string{"all", "last30"} {
		totals := wire[name].(map[string]any)
		if totals["first"] != nil || totals["last"] != nil || !reflect.DeepEqual(totals["classes"], []any{}) || totals["measured"] != float64(0) {
			t.Errorf("%s should not manufacture a timestamp, measurement or class: %+v", name, totals)
		}
	}
}

func breakdownRecord(id, started int64, mode string, classes ...RateClass) RunRecord {
	r := rollupRecord(id, started)
	r.Mode = mode
	var ms, usd int64
	for _, c := range classes {
		ms += c.RealizedMS
		usd += c.USDMicros
	}
	r.Savings = Savings{RealizedMS: ms, PostLaunchMS: ms}
	r.Totals = Totals{Jobs: 1, Tracked: 1, Commands: 1, Skipped: 1}
	r.Comparison = &Comparison{WithoutMS: ms, Matched: 1}
	r.Cost = &Cost{Rates: "stoop-rates/2", PricedMS: ms, USDMicros: usd}
	r.Breakdown = &Breakdown{Jobs: JobOutcomes{Stooped: 1}, Classes: classes}
	return r
}

func TestReportOverageSubMinuteFloorsAndKnownSizes(t *testing.T) {
	now := time.Unix(1800, 0)
	// Two separate 50 ms attempts on 2x4: prepaid floors are 1 + 1 = 2,
	// overage floors are 2 + 2 = 4 (not 3 from 2*1.5, not 5 from floor(100*3000/60000)).
	a := breakdownRecord(1, 1001, "private", RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 50, USDMicros: 1})
	b := breakdownRecord(2, 1002, "private", RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 50, USDMicros: 1})
	records := []RunRecord{a, b}

	off, _, _, _ := summarize(records, nil, reportQuery{}, now)
	if off.All.USD != 2 || off.All.Overage != nil || off.Last30.Overage != nil || off.Days[0].Totals.Overage != nil || off.BySource[0].OverageAdded != nil {
		t.Fatalf("overage disabled should omit extensions: %+v", off)
	}
	rawOff, err := json.Marshal(off)
	if err != nil || strings.Contains(string(rawOff), "overage") {
		t.Fatalf("disabled wire leaked overage keys: %s, %v", rawOff, err)
	}

	on, _, _, _ := summarize(records, nil, reportQuery{Overage: true}, now)
	wantOverage := &reportOverage{
		Added: 2,
		Classes: []RateClass{
			{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 3000, RealizedMS: 100, USDMicros: 4},
		},
	}
	if on.All.USD != 2 || !reflect.DeepEqual(on.All.Overage, wantOverage) ||
		!reflect.DeepEqual(on.Last30.Overage, wantOverage) ||
		!reflect.DeepEqual(on.Days[0].Totals.Overage, wantOverage) ||
		on.BySource[0].OverageAdded == nil || *on.BySource[0].OverageAdded != 2 {
		t.Fatalf("sub-minute floors wrong: all=%+v last30=%+v day=%+v group=%+v", on.All, on.Last30, on.Days[0].Totals, on.BySource[0])
	}

	// All three Namespace sizes plus a zero-diff row (10 ms -> 0 prepaid, 0 overage)
	// still carry the extension because an applicable Namespace row exists.
	allSizes := []RunRecord{
		breakdownRecord(3, 1003, "private",
			RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 10, USDMicros: 0},
			RateClass{Class: "namespace-linux-amd64-4x8", USDMicrosPerMinute: 4000, RealizedMS: 720000, USDMicros: 48000},
			RateClass{Class: "namespace-linux-amd64-8x16", USDMicrosPerMinute: 8000, RealizedMS: 1800000, USDMicros: 240000},
		),
	}
	s, _, _, _ := summarize(allSizes, nil, reportQuery{Overage: true}, now)
	wantAllSizes := &reportOverage{
		Added: 144000,
		Classes: []RateClass{
			{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 3000, RealizedMS: 10, USDMicros: 0},
			{Class: "namespace-linux-amd64-4x8", USDMicrosPerMinute: 6000, RealizedMS: 720000, USDMicros: 72000},
			{Class: "namespace-linux-amd64-8x16", USDMicrosPerMinute: 12000, RealizedMS: 1800000, USDMicros: 360000},
		},
	}
	if s.All.USD != 288000 || !reflect.DeepEqual(s.All.Overage, wantAllSizes) {
		t.Fatalf("all namespace sizes: %+v", s.All.Overage)
	}
	zeroOnly := []RunRecord{
		breakdownRecord(4, 1004, "private", RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 10, USDMicros: 0}),
	}
	z, _, _, _ := summarize(zeroOnly, nil, reportQuery{Overage: true}, now)
	rawZero, err := json.Marshal(z)
	if err != nil || z.All.Overage == nil || z.All.Overage.Added != 0 || z.BySource[0].OverageAdded == nil || *z.BySource[0].OverageAdded != 0 ||
		!strings.Contains(string(rawZero), `"overage_added":0`) {
		t.Fatalf("zero-diff applicable row must retain zero extension: %s, %v", rawZero, err)
	}
}

func TestReportOveragePrivatePublicMixedLumpUnknownAndGroups(t *testing.T) {
	now := time.Unix(40*86400+1800, 0)
	pr1, pr2 := int64(41), int64(42)

	// Public repo: GitHub runners are 0 and omitted from overage.classes; Namespace runners still reprice.
	pubGitHubOnly := breakdownRecord(1, now.Unix()-100, "public", RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 0, RealizedMS: 600000, USDMicros: 0})
	sPubOnly, _, _, _ := summarize([]RunRecord{pubGitHubOnly}, nil, reportQuery{Overage: true}, now)
	if sPubOnly.All.Overage != nil || sPubOnly.BySource[0].OverageAdded != nil {
		t.Fatalf("public GitHub-only repo must omit overage: %+v", sPubOnly)
	}
	pubMixed := breakdownRecord(2, now.Unix()-100, "public",
		RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 0, RealizedMS: 600000, USDMicros: 0},
		RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 744000, USDMicros: 24800},
	)
	sPubMixed, _, _, _ := summarize([]RunRecord{pubMixed}, nil, reportQuery{Overage: true}, now)
	if sPubMixed.All.USD != 24800 || sPubMixed.All.Overage == nil || sPubMixed.All.Overage.Added != 12400 ||
		len(sPubMixed.All.Overage.Classes) != 1 || sPubMixed.All.Overage.Classes[0].Class != "namespace-linux-amd64-2x4" {
		t.Fatalf("public mixed repo: %+v", sPubMixed.All)
	}

	// Private repo: PRICED composition plus older/unpaired/v1/legacy runs and distinct last30/day/group scopes.
	// Older run (>30 days ago) with Namespace; today's runs are GitHub-only so last30 omits overage.
	oldNS := breakdownRecord(10, 1000, "private",
		RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 744000, USDMicros: 24800},
	)
	oldNS.Run.RefKind, oldNS.Run.WorkflowID, oldNS.Run.PRNumber = "pull_request", 101, &pr1

	oldNS2 := breakdownRecord(11, 1001, "private",
		RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 1800000, USDMicros: 180000},
		RateClass{Class: "namespace-linux-amd64-8x16", USDMicrosPerMinute: 8000, RealizedMS: 1800000, USDMicros: 240000},
	)
	oldNS2.Run.RefKind, oldNS2.Run.WorkflowID, oldNS2.Run.PRNumber = "pull_request", 101, &pr1

	oldNS3 := breakdownRecord(12, 1002, "private",
		RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 45001, USDMicros: 1500},
	)
	oldNS3.Run.RefKind, oldNS3.Run.WorkflowID = "branch", 102

	// Today's runs: private GitHub-only (in PR #42 alongside a Namespace 4x8 on day 1, wait - put today's PR #42 GitHub only
	// and check last30 omits overage, while another PR on day 1 tests mixed PR).
	todayGH := breakdownRecord(13, now.Unix()-60, "private",
		RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 600000, USDMicros: 60000},
	)
	todayGH.Run.RefKind, todayGH.Run.WorkflowID, todayGH.Run.PRNumber = "merge_queue", 103, &pr2

	// Legacy stoop-rates/1 lump on day 0 (retained, never repriced).
	lump := rollupRecord(14, 1003)
	lump.Savings = Savings{RealizedMS: 600000, PlannerMS: 600000}
	lump.Comparison = &Comparison{WithoutMS: 600000, Matched: 1}
	lump.Cost = &Cost{Rates: "stoop-rates/1", PricedMS: 600000, USDMicros: 40000}
	lump.Run.RefKind, lump.Run.WorkflowID = "branch", 102

	// Measured stoop-rates/2 with unpriced time only.
	unpriced := breakdownRecord(15, 1004, "private")
	unpriced.Savings = Savings{RealizedMS: 120000, PostLaunchMS: 120000}
	unpriced.Comparison = &Comparison{WithoutMS: 120000, Matched: 1}
	unpriced.Cost = &Cost{Rates: "stoop-rates/2", UnpricedMS: 120000}
	unpriced.Breakdown = &Breakdown{Jobs: JobOutcomes{Stooped: 1}}
	unpriced.Run.RefKind, unpriced.Run.WorkflowID = "branch", 102

	// V1, unmeasured (Comparison == nil), and unpaired (Matched == 0) must not alter overage.
	v1 := rollupRecord(16, 1005)
	v1.V, v1.Cost, v1.Comparison = 1, nil, nil
	unmeasured := breakdownRecord(17, 1006, "private", RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 60000, USDMicros: 2000})
	unmeasured.Comparison = nil
	unpaired := breakdownRecord(18, 1007, "private", RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 60000, USDMicros: 2000})
	unpaired.Comparison = &Comparison{Unmatched: 1}

	b1, b2 := "feat/ns", "feat/other"
	live := map[string]labels{
		"12/1": {Branch: &b1},
		"14/1": {Branch: &b2},
		"15/1": {Branch: &b2},
	}
	records := []RunRecord{oldNS, oldNS2, oldNS3, todayGH, lump, unpriced, v1, unmeasured, unpaired}
	s, _, _, _ := summarize(records, live, reportQuery{Overage: true}, now)

	// Prepaid USD: 24800 + 420000 + 1500 + 60000 + 40000 = 546300; added = 12400 + 120000 + 750 = 133150.
	wantAll := &reportOverage{
		Added: 133150,
		Classes: []RateClass{
			{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 3000, RealizedMS: 789001, USDMicros: 39450},
			{Class: "namespace-linux-amd64-8x16", USDMicrosPerMinute: 12000, RealizedMS: 1800000, USDMicros: 360000},
		},
	}
	if s.All.USD != 546300 || s.All.LegacyUSDMicros != 40000 || !reflect.DeepEqual(s.All.Overage, wantAll) {
		t.Fatalf("mixed all totals: usd=%d legacy=%d overage=%+v", s.All.USD, s.All.LegacyUSDMicros, s.All.Overage)
	}
	if s.Last30.Runs != 1 || s.Last30.USD != 60000 || s.Last30.Overage != nil {
		t.Fatalf("last30 with only GitHub runs must omit overage: %+v", s.Last30)
	}
	if len(s.Days) != 2 || !reflect.DeepEqual(s.Days[0].Totals.Overage, wantAll) || s.Days[1].Totals.Overage != nil {
		t.Fatalf("day scopes wrong: day0=%+v day1=%+v", s.Days[0].Totals.Overage, s.Days[1].Totals.Overage)
	}

	groupByKey := func(list []*reportGroup) map[string]*reportGroup {
		out := make(map[string]*reportGroup, len(list))
		for _, g := range list {
			out[g.Key] = g
		}
		return out
	}
	src := groupByKey(s.BySource)
	wf := groupByKey(s.ByWorkflow)
	prs := groupByKey(s.ByPR)
	br := groupByKey(s.ByBranch)
	if *src["pull_request"].OverageAdded != 132400 || *src["branch"].OverageAdded != 750 || src["merge_queue"].OverageAdded != nil {
		t.Fatalf("by_source overage_added: %+v", src)
	}
	if *wf["101"].OverageAdded != 132400 || *wf["102"].OverageAdded != 750 || wf["103"].OverageAdded != nil {
		t.Fatalf("by_workflow overage_added: %+v", wf)
	}
	if *prs["41"].OverageAdded != 132400 || prs["42"].OverageAdded != nil {
		t.Fatalf("by_pr overage_added: %+v", prs)
	}
	if *br["feat/ns"].OverageAdded != 750 || br["feat/other"].OverageAdded != nil {
		t.Fatalf("by_branch overage_added: %+v", br)
	}

	// Single PR holding private GitHub x64 (10 min = 60,000) and Namespace 4x8 (12 min = 48,000 -> 72,000).
	ghPR := breakdownRecord(21, 1010, "private", RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 600000, USDMicros: 60000})
	nsPR := breakdownRecord(22, 1011, "private", RateClass{Class: "namespace-linux-amd64-4x8", USDMicrosPerMinute: 4000, RealizedMS: 720000, USDMicros: 48000})
	ghPR.Run.RefKind, ghPR.Run.PRNumber = "pull_request", &pr1
	nsPR.Run.RefKind, nsPR.Run.PRNumber = "pull_request", &pr1
	sPR, _, _, _ := summarize([]RunRecord{ghPR, nsPR}, nil, reportQuery{Overage: true}, now)
	if sPR.ByPR[0].USD != 108000 || sPR.ByPR[0].OverageAdded == nil || *sPR.ByPR[0].OverageAdded != 24000 {
		t.Fatalf("PR holding GH + 4x8: %+v", sPR.ByPR[0])
	}
}

func TestReportOverageCostSortAcrossPagesAndFilters(t *testing.T) {
	now := time.Unix(1800, 0)
	pr := int64(99)
	// Core three from spec: lump 65,000; private GH x64 60,000; NS 4x8 48,000 (72,000 overage).
	lump := rollupRecord(1, 1001)
	lump.Run.RefKind, lump.Run.PRNumber = "pull_request", &pr
	lump.Savings = Savings{RealizedMS: 650000, PlannerMS: 650000}
	lump.Comparison = &Comparison{WithoutMS: 650000, Matched: 1}
	lump.Cost = &Cost{Rates: "stoop-rates/1", PricedMS: 650000, USDMicros: 65000}

	gh := breakdownRecord(2, 1002, "private", RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: 600000, USDMicros: 60000})
	gh.Run.RefKind, gh.Run.PRNumber = "pull_request", &pr

	ns := breakdownRecord(3, 1003, "private", RateClass{Class: "namespace-linux-amd64-4x8", USDMicrosPerMinute: 4000, RealizedMS: 720000, USDMicros: 48000})
	ns.Run.RefKind, ns.Run.PRNumber = "pull_request", &pr

	// Add 20 more matching PR runs priced between 61,000 and 63,000 (at 61,100..63,000) plus 1 measured zero,
	// 1 unpriced run, and 1 non-matching branch run with high cost to test filter + 2-page boundary.
	records := []RunRecord{lump, gh, ns}
	for i := int64(1); i <= 20; i++ {
		r := breakdownRecord(100+i, 1100+i, "private", RateClass{
			Class: "github-linux-x64", USDMicrosPerMinute: 6000, RealizedMS: (610 + i) * 1000, USDMicros: (610 + i) * 100,
		})
		r.Run.RefKind, r.Run.PRNumber = "pull_request", &pr
		records = append(records, r)
	}
	zero := breakdownRecord(201, 1201, "public", RateClass{Class: "github-linux-x64", USDMicrosPerMinute: 0, RealizedMS: 60000, USDMicros: 0})
	zero.Run.RefKind, zero.Run.PRNumber = "pull_request", &pr
	unpriced := breakdownRecord(202, 1202, "private")
	unpriced.Run.RefKind, unpriced.Run.PRNumber = "pull_request", &pr
	unpriced.Savings = Savings{RealizedMS: 60000, PostLaunchMS: 60000}
	unpriced.Comparison = &Comparison{WithoutMS: 60000, Matched: 1}
	unpriced.Cost = &Cost{Rates: "stoop-rates/2", UnpricedMS: 60000}
	unpriced.Breakdown = &Breakdown{Jobs: JobOutcomes{Stooped: 1}}
	excluded := breakdownRecord(203, 1203, "private", RateClass{Class: "namespace-linux-amd64-8x16", USDMicrosPerMinute: 8000, RealizedMS: 6000000, USDMicros: 800000})
	excluded.Run.RefKind = "branch"
	records = append(records, zero, unpriced, excluded)

	// Prepaid desc: lump(65k) is #1, 20 GH runs(63k..61.1k) are #2..#21 (GH #119..#101), so page 2 starts with 61.1k, gh(60k), ns(48k), zero(0), unpriced(-1).
	qPre := reportQuery{Source: "pull_request", Sort: "cost", Dir: "desc", Page: 1}
	_, p1Pre, _, pages := summarize(records, nil, qPre, now)
	qPre.Page = 2
	_, p2Pre, _, _ := summarize(records, nil, qPre, now)
	if pages != 2 || p1Pre[0].Run.ID != 1 || p2Pre[0].Run.ID != 101 || p2Pre[1].Run.ID != 2 || p2Pre[2].Run.ID != 3 || p2Pre[3].Run.ID != 201 || p2Pre[4].Run.ID != 202 {
		t.Fatalf("prepaid desc order across pages wrong: p1[0]=%d p2=%d,%d,%d,%d,%d", p1Pre[0].Run.ID, p2Pre[0].Run.ID, p2Pre[1].Run.ID, p2Pre[2].Run.ID, p2Pre[3].Run.ID, p2Pre[4].Run.ID)
	}

	// Overage desc: ns(72k) moves to #1 on page 1, lump(65k) is #2, pushing 61.1k + gh(60k) + zero + unpriced to page 2.
	qOver := reportQuery{Source: "pull_request", Sort: "cost", Dir: "desc", Page: 1, Overage: true}
	s1, p1Over, _, pagesOver := summarize(records, nil, qOver, now)
	qOver.Page = 2
	s2, p2Over, _, _ := summarize(records, nil, qOver, now)
	if pagesOver != 2 || !reflect.DeepEqual(s1, s2) || p1Over[0].Run.ID != 3 || p1Over[1].Run.ID != 1 ||
		p2Over[0].Run.ID != 102 || p2Over[1].Run.ID != 101 || p2Over[2].Run.ID != 2 || p2Over[3].Run.ID != 201 || p2Over[4].Run.ID != 202 {
		t.Fatalf("overage desc across pages wrong: p1=%d,%d p2=%d,%d,%d,%d,%d", p1Over[0].Run.ID, p1Over[1].Run.ID, p2Over[0].Run.ID, p2Over[1].Run.ID, p2Over[2].Run.ID, p2Over[3].Run.ID, p2Over[4].Run.ID)
	}
	// Check immutable published rows: ns still has stored prepaid USD 48,000.
	if p1Over[0].Cost.USDMicros != 48000 || ns.Cost.USDMicros != 48000 {
		t.Fatalf("published row cost mutated: %+v", p1Over[0].Cost)
	}

	// Overage asc: unpriced(-1), zero(0), gh(60k), 20 GH runs(61.1k..63k) fill page 1 (20..23 -> wait: 1+1+1+17=20),
	// leaving 62.8k, 62.9k, 63k, lump(65k), ns(72k) on page 2.
	qAsc := reportQuery{Source: "pull_request", Sort: "cost", Dir: "asc", Page: 1, Overage: true}
	_, p1Asc, _, _ := summarize(records, nil, qAsc, now)
	qAsc.Page = 2
	_, p2Asc, _, _ := summarize(records, nil, qAsc, now)
	if p1Asc[0].Run.ID != 202 || p1Asc[1].Run.ID != 201 || p1Asc[2].Run.ID != 2 || p1Asc[3].Run.ID != 101 ||
		p2Asc[3].Run.ID != 1 || p2Asc[4].Run.ID != 3 {
		t.Fatalf("overage asc across pages wrong: p1=%d,%d,%d,%d p2=%d,%d", p1Asc[0].Run.ID, p1Asc[1].Run.ID, p1Asc[2].Run.ID, p1Asc[3].Run.ID, p2Asc[3].Run.ID, p2Asc[4].Run.ID)
	}
}
