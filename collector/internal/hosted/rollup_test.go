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
	r.URL.RawQuery = "view=report&page=2&source=merge_queue&workflow=123&sort=cost&dir=asc&gaps=1&unpriced=1"
	r.Header.Set("X-Stoop-Search", "%23Test%2FOne%2BTwo%20%C3%A9")
	want := reportQuery{Source: "merge_queue", Workflow: "123", Q: "#Test/One+Two é", Gaps: true, Unpriced: true, Sort: "cost", Dir: "asc", Page: 2}
	if q, err := parseReportQuery(r); err != nil || q != want {
		t.Fatalf("filtered report: %+v, %v", q, err)
	}
	r.Header.Del("X-Stoop-Search")
	for _, raw := range []string{
		"view=other", "view=report&view=report", "before=abcd", "other=1", "q=branch", "source=%XX", "source=push", "source=", "source=tag&source=tag",
		"workflow=-2", "workflow=0", "workflow=9007199254740992", "workflow=1.5", "page=0", "page=-1", "page=%2B2", "page=abc", "page=9999999999999999999999",
		"gaps=yes", "unpriced=2", "sort=jobs", "dir=ascending", "dir=asc&dir=desc",
	} {
		r.URL.RawQuery = raw
		if _, err := parseReportQuery(r); err == nil {
			t.Errorf("accepted invalid query %q", raw)
		}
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
		JobsRecorded: 2, Outcomes: JobOutcomes{Full: 1, Other: 1}, Classes: []RateClass{},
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
