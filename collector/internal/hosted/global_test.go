package hosted

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/totals"
)

func (f *fakeStore) Planned(_ context.Context, _ []string, admit func(Repository) bool) (map[int64]int64, error) {
	if f.err != nil || !admit(f.repo) {
		return nil, f.err
	}
	days := make(map[int64]int64)
	return days, accumulatePlanned(days, f.repo, f.history())
}

func TestGlobalReading(t *testing.T) {
	h, store, github, _ := fixture(t)
	rec, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	store.repo.Mode, store.repo.Visibility = "private", "private"
	rec.Savings = Savings{RealizedMS: 4_200_000, PlannerMS: 3_600_000, PostLaunchMS: 600_000, ProjectedMS: 30_000_000}
	rec.Comparison = &Comparison{WithoutMS: 4_200_000, Matched: 2}
	rec.BadgeSnapshot = &BadgeSnapshot{AsOf: rec.Run.UpdatedAt, Jobs: 8, NetSavedMS: 99_999_999}
	store.rec = rec
	projects := int64(1)
	window := totals.Window{
		From: "2025-12-04", To: "2026-01-02", Jobs: 1, Projects: &projects,
		Metrics: totals.Metrics{Checks: 4, Skipped: 1, SavedMS: 600_000, OverheadMS: 60_000, NetSavedMS: 540_000},
	}
	raw := totals.Response{
		V: 1, AsOf: "2026-01-02T00:00:00Z", Last30: window,
		Since: totals.SinceWindow{Window: window, Complete: true, CompleteFrom: "2025-12-20"},
	}
	raw.Since.From = raw.Since.CompleteFrom
	raw.Since.Projects = nil
	calls := 0
	h.metrics = testMetrics(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != totalsURL || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected report-specific read: %s", r.URL)
		}
		b, _ := json.Marshal(raw)
		return metricsResponse(200, string(b)), nil
	})
	h.metrics.planned = h.plannedTotals
	h.metrics.now = func() time.Time { return time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC) }
	w := request(h, "GET", "/v1/totals", nil, nil)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("response %d, headers %v", w.Code, w.Header())
	}
	// Compare the entire wire object, including the absence of any repository
	// IDs, visibility breakdown, labels, commands, badge data or run links.
	want := raw
	for _, p := range []*totals.Window{&want.Last30, &want.Since.Window} {
		p.Planned = &totals.Planned{From: raw.Since.From, SavedMS: 3_600_000}
		p.SavedMS, p.NetSavedMS = 4_200_000, 4_140_000
	}
	b, _ := json.Marshal(want)
	if strings.TrimSpace(w.Body.String()) != string(b) {
		t.Fatalf("combined response %s, want %s", w.Body.String(), b)
	}
	page := request(h, "GET", "/", nil, nil)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "1h, 9m") || calls != 1 || github.calls != 0 {
		t.Fatalf("HTML and API did not share a single combined reading: %d, %d requests, %d GitHub calls", page.Code, calls, github.calls)
	}
	for _, tc := range []struct {
		method, path string
		status       int
	}{{"GET", "/v1/totals?repo=some/project", 400}, {"POST", "/v1/totals", 404}} {
		if got := request(h, tc.method, tc.path, nil, nil).Code; got != tc.status {
			t.Errorf("%s %s: %d", tc.method, tc.path, got)
		}
	}
	h.metrics.cachedUntil = time.Time{}
	store.err = errors.New("unavailable")
	if got := request(h, "GET", "/v1/totals", nil, nil); got.Code != 503 || strings.Contains(got.Body.String(), "saved_ms") {
		t.Fatal("missing report data became a job-only total")
	}
	if got := request(h, "GET", "/", nil, nil); !strings.Contains(got.Body.String(), "unavailable right now") {
		t.Fatal("missing report data was not disclosed")
	}
	h.ViewsAccepted = false
	if got := request(h, "GET", "/v1/totals", nil, nil); got.Code != 410 {
		t.Fatalf("disabled reports returned %d", got.Code)
	}
}

func TestCombinedDataCannotReenterTheJobReader(t *testing.T) {
	projects := int64(2)
	p := totals.Window{
		From: "2026-01-01", To: "2026-01-30", Projects: &projects,
		Planned: &totals.Planned{From: "2026-01-01", SavedMS: 1},
	}
	p.SavedMS, p.NetSavedMS = 1, 1
	b, _ := json.Marshal(totals.Response{
		V: 1, AsOf: "2026-01-30T11:30:00Z", Last30: p,
		Since: totals.SinceWindow{Window: p, Complete: true, CompleteFrom: p.From},
	})
	m := testMetrics(func(*http.Request) (*http.Response, error) { return metricsResponse(200, string(b)), nil })
	if m.publicTotals(t.Context()) != nil {
		t.Fatal("accepted a reading which already contains planner credit")
	}
}

func TestCombinedReadingExpiresAtMidnightOrOnStaleInput(t *testing.T) {
	now := time.Date(2026, 6, 9, 23, 59, 58, 0, time.UTC)
	var data totals.Response
	data.Last30.From, data.Last30.To, data.Since.To = "2026-05-11", "2026-06-09", "2026-06-09"
	for _, row := range []struct {
		stamp string
		at    time.Time
		want  time.Duration
	}{
		{"2026-06-09T23:59:51Z", now, 2 * time.Second},
		{"2026-06-09T23:58:59Z", now, time.Second},
		{"2026-06-09T23:58:00Z", now, 0},
		{"2026-06-09T23:59:57Z", now.Add(3 * time.Second), 0},
		{"2026-06-10T00:00:01Z", now.Add(3 * time.Second), 0},
		{"2026-06-09T23:59:55Z", now.Add(-2 * time.Minute), 0},
	} {
		data.AsOf = row.stamp
		until := snapshotExpiry(&data, row.at)
		if got := max(time.Duration(0), until.Sub(row.at)); got != row.want {
			t.Fatalf("as of %s at %s: lifetime %s, want %s", row.stamp, row.at, got, row.want)
		}
	}
}

func TestPlannerCoverageWindows(t *testing.T) {
	to := time.Date(2026, 6, 9, 0, 0, 0, 0, time.UTC)
	d := to.Unix() / secondsPerDay
	var v totals.Response
	v.Last30.From, v.Last30.To = "2026-05-11", "2026-06-09"
	v.Since.From, v.Since.To = "2025-10-01", v.Last30.To
	v.Last30.Metrics = totals.Metrics{OverheadMS: 100, NetSavedMS: -100}
	days := map[int64]int64{d + 1: 999, d: 4, d - 29: 8, d - 30: 16, d - 89: 32, d - 90: 999}
	if !includePlanned(&v, days) || v.Last30.NetSavedMS != -88 || v.Since.NetSavedMS != 60 ||
		v.Last30.Planned.From != v.Last30.From || v.Since.Planned.From != "2026-03-12" || v.Since.Planned.SavedMS != 60 {
		t.Fatalf("wrong window boundaries: %+v", v)
	}
	if includePlanned(&v, days) {
		t.Fatal("added planner time twice")
	}
	v.Last30.Planned, v.Since.Planned = nil, nil
	if includePlanned(&v, map[int64]int64{d: maxJSONInteger}) {
		t.Fatal("accepted an unsafe total")
	}
}

func TestHostedFirestorePlanned(t *testing.T) {
	s := NewStore(hostedDatabase(t)).(*firestoreStore)
	h := Handler{Store: s, Owners: map[string]struct{}{"20": {}}, Repositories: map[string]string{"11": "21"}}
	private := Repository{ID: "11", OwnerID: "21", InstallationID: "30", Mode: "private", Visibility: "private"}
	public := Repository{ID: "10", OwnerID: "20", InstallationID: "31", Mode: "public", Visibility: "public"}
	rec, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	day := rec.Run.StartedAt / secondsPerDay
	publish := func(repo Repository, name string, attempt int64) {
		t.Helper()
		rec.Run.Attempt, rec.Mode = attempt, repo.Mode
		if err := s.Publish(t.Context(), name, repo, rec); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int64) {
		t.Helper()
		days, err := h.plannedTotals(t.Context())
		if err != nil || days[day] != want || len(days) != 1 {
			t.Fatalf("planner credit %v, want %d: %v", days, want, err)
		}
	}
	publish(private, "example/one", 1)
	publish(private, "example/one", 1)
	publish(private, "example/one", 2)
	publish(public, "example/two", 1)
	check(30)
	// A replacement changes the credit without duplicating the attempt.
	rec.Savings.PlannerMS, rec.Savings.PostLaunchMS = 7, 18
	publish(private, "example/one", 1)
	check(27)
	rec.Comparison = nil
	publish(private, "example/one", 2)
	check(17)
	delete(h.Repositories, private.ID)
	check(10)
	h.Repositories[private.ID] = private.OwnerID
	if err := s.Withdraw(t.Context(), public); err != nil {
		t.Fatal(err)
	}
	check(7)
}
