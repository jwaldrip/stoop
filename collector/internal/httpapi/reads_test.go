package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	firestorestore "github.com/jwaldrip/stoop/collector/internal/store/firestore"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

func TestReadMemory(t *testing.T)                { runReadContract(t, memory.New()) }
func TestReadFirestore(t *testing.T)             { firestoreReads(t, runReadContract) }
func TestImmediateReportsMemory(t *testing.T)    { runFreshContract(t, memory.New()) }
func TestImmediateReportsFirestore(t *testing.T) { firestoreReads(t, runFreshContract) }

func firestoreReads(t *testing.T, contract func(*testing.T, store.Store)) {
	t.Helper()
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	client, err := firestore.NewClient(context.Background(), fmt.Sprintf("stoop-reads-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	contract(t, firestorestore.NewForEmulator(client))
}

type readClock struct{ now time.Time }

func (c *readClock) Now() time.Time { return c.now }

// Independent readers retain their badge cache until its one-minute expiry.
func runFreshContract(t *testing.T, db store.Store) {
	t.Helper()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	clock := &readClock{now}
	key := make([]byte, 32)
	project, err := identity.RepositoryIDProject(testIdentity().RepositoryID)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := identity.PKey(key, project)
	if err != nil {
		t.Fatal(err)
	}
	writer := fixture()
	writer.Ingest = ingest.New(db, key, clock)
	reader := func() *Handler {
		return &Handler{
			Reads:         totals.New(db, clock.Now, nil),
			ReadsAccepted: true, BadgeReadsAccepted: true,
			Limits: limits.New(clock.Now), Logs: &logx.Counters{},
		}
	}
	a, b := reader(), reader()
	get := func(h *Handler, path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("read status=%d cache=%q", w.Code, w.Header().Get("Cache-Control"))
		}
		return w.Body.String()
	}
	base := "/b/" + handle
	check := func(h *Handler, jobs, checks, net int64) string {
		t.Helper()
		var all totals.Response
		if err := json.Unmarshal([]byte(get(h, "/v1/totals")), &all); err != nil {
			t.Fatal(err)
		}
		if all.Last30.Projects == nil || *all.Last30.Projects != jobs || !all.Since.Complete {
			t.Fatalf("wrong project count or missing history: %+v", all)
		}
		for _, w := range []totals.Window{all.Last30, all.Since.Window} {
			if w.Jobs != jobs || w.JobsSkipping != jobs || w.Checks != checks || w.Skipped != checks || w.NetSavedMS != net {
				t.Fatalf("want %d jobs, %d checks and %d ms net, got %+v", jobs, checks, net, w)
			}
		}
		var value *int64
		if jobs > 0 {
			value = &net
		}
		want, err := badge.SVG("ci", value)
		if err != nil {
			t.Fatal(err)
		}
		got := get(h, base+".svg")
		if got != string(want) {
			t.Fatalf("badge mismatch: got %q want %q", got, want)
		}
		return got
	}
	var report schema.Report
	if err := json.Unmarshal(sample(schema.GitHubActions), &report); err != nil {
		t.Fatal(err)
	}
	send := func(seq int64) {
		t.Helper()
		report.Seq = seq
		report.Counters = schema.Counters{Checks: seq, Skipped: seq, SavedMS: seq * 180000, LargestSavedMS: 180000, OverheadMS: seq * 5000}
		body, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if got := request(writer, body, "application/json"); got.Code != http.StatusNoContent {
			t.Fatalf("report %d: %d", seq, got.Code)
		}
	}
	empty := check(a, 0, 0, 0)
	send(1)
	if got := get(a, base+".svg"); got != empty {
		t.Fatal("cached empty badge changed before expiry")
	}
	clock.now = clock.now.Add(time.Minute)
	first := check(a, 1, 1, 175000)
	if first == empty || check(b, 1, 1, 175000) != first {
		t.Fatal("first report not reflected in both badges")
	}
	send(2)
	send(1) // A stale delivery cannot replace the newer report.
	if got := get(a, base+".svg"); got != first {
		t.Fatal("cached badge changed before expiry")
	}
	clock.now = clock.now.Add(time.Minute)
	second := check(a, 1, 2, 350000)
	if second == first || check(b, 1, 2, 350000) != second {
		t.Fatal("replacement not reflected in both badges")
	}
}

func runReadContract(t *testing.T, db store.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	a := strings.Repeat("a", 26)
	b := strings.Repeat("b", 26)
	empty := strings.Repeat("c", 26)
	unknown := strings.Repeat("d", 26)
	jobs := []store.Job{
		{ID: "badge", PKey: a, Source: store.CI, Day: "2026-12-02", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 15_120_000, LargestSavedMS: 15_120_000}},
		{
			ID: "fold", PKey: b, Source: store.CI, Day: "2026-11-27", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35),
			Counters: schema.Counters{Checks: 2, Skipped: 1, SavedMS: 120_000, OverheadMS: 30_000, LargestSavedMS: 120_000, LongestUnchangedS: 5, InputsChecked: 3},
			Timed:    &store.Timed{Jobs: 1, Checks: 2, SavedMS: 120_000, OverheadMS: 30_000, BaselineMS: 360_000},
		},
		{ID: "live", PKey: b, Source: store.CI, Day: "2026-12-01", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 60_000, OverheadMS: 20_000, LargestSavedMS: 60_000, LongestUnchangedS: 3, InputsChecked: 2}},
		{ID: "dev", PKey: a, Source: store.Developer, Day: "2026-12-01", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 3, Skipped: 2, SavedMS: 90_000, OverheadMS: 10_000, LargestSavedMS: 90_000, LongestUnchangedS: 17, InputsChecked: 7}},
	}
	err := db.Update(ctx, func(tx store.Tx) error {
		for _, j := range jobs {
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		for _, p := range []store.Project{{ID: a, LastDay: "2026-12-02", DevLastDay: "2026-12-01", ExpireAt: now.AddDate(0, 0, 35)}, {ID: b, LastDay: "2026-12-01", PrevDay: "2026-11-27", ExpireAt: now.AddDate(0, 0, 35)}, {ID: empty, ExpireAt: now.AddDate(0, 0, 35)}} {
			if err := tx.PutProject(p); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.MarkLaunch(ctx, store.CI, "2026-11-27"); err != nil {
		t.Fatal(err)
	}
	if err = db.MarkLaunch(ctx, store.Developer, "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Reads: totals.New(db, func() time.Time { return now }, nil), Limits: limits.New(func() time.Time { return now }), Logs: &logx.Counters{}, ReadsAccepted: true, BadgeReadsAccepted: true}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	svg := get("/b/" + a + ".svg")
	if svg.Code != 200 {
		t.Fatalf("svg status %d", svg.Code)
	}
	gold, err := os.ReadFile(filepath.Join("../../badge/golden/ci-hours-minutes.svg"))
	if err != nil {
		t.Fatal(err)
	}
	if svg.Body.String() != string(gold) {
		t.Fatal("badge golden mismatch")
	}
	if svg.Header().Get("Content-Type") != "image/svg+xml" || svg.Header().Get("X-Content-Type-Options") != "nosniff" || svg.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; sandbox" {
		t.Fatal("badge headers")
	}
	no1, no2 := get("/b/"+empty+".svg"), get("/b/"+unknown+".svg")
	if no1.Code != 200 || no1.Body.String() != no2.Body.String() {
		t.Fatal("empty SVG differs")
	}
	j1, j2 := get("/b/"+empty+".json"), get("/b/"+unknown+".json")
	if j1.Code != http.StatusGone || j2.Code != http.StatusGone || j1.Body.Len() != 0 || j2.Body.Len() != 0 {
		t.Fatal("retired JSON responses differ")
	}
	if got := get("/b/invalid.svg"); got.Code != 404 {
		t.Fatalf("invalid badge=%d", got.Code)
	}
	totalsBody := get("/v1/totals")
	if totalsBody.Code != 200 {
		t.Fatalf("totals status=%d", totalsBody.Code)
	}
	const counts = `"jobs":3,"jobs_skipping":3,"checks":4,"skipped":3,"skipped_unknown":0,"saved_ms":15300000,"overhead_ms":50000,"net_saved_ms":15250000,"largest_saved_ms":15120000,"longest_unchanged_s":5,"inputs_checked":5,` +
		`"developer":{"checks":3,"skipped":2,"skipped_unknown":0,"saved_ms":90000,"overhead_ms":10000,"net_saved_ms":80000,"largest_saved_ms":90000,"longest_unchanged_s":17,"inputs_checked":7},` +
		`"timed":{"jobs":1,"checks":2,"saved_ms":120000,"overhead_ms":30000,"net_saved_ms":90000,"baseline_ms":360000},"work":{"jobs":0,"baseline_ms":0,"work_ms":0}`
	want := `{"v":1,"as_of":"2026-12-02T12:00:00Z","last_30_days":{"from":"2026-11-03","to":"2026-12-02","projects":2,` + counts +
		`},"since_launch":{"from":"2026-11-27","to":"2026-12-02",` + counts + `,"complete":true,"complete_from":"2026-11-27","unverified_days":0,"pending_days":0}}`
	if totalsBody.Body.String() != want {
		t.Fatalf("totals mismatch:\n%s", totalsBody.Body.String())
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := totals.New(db, func() time.Time { return now }, nil).Totals(ctx, true, func() bool { return true })
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	dev := jobs[3]
	dev.ID = "dev2"
	dev.Counters.Checks = 7
	err = db.Update(ctx, func(tx store.Tx) error { return tx.PutJob(dev) })
	if err != nil {
		t.Fatal(err)
	}
	again := get("/b/" + a + ".svg")
	if again.Body.String() != svg.Body.String() {
		t.Fatal("developer changed CI badge")
	}
}

type readSwitchStore struct {
	store.Store
	launches   atomic.Int64
	aggregates atomic.Int64
	sums       atomic.Int64
	lookups    atomic.Int64
}

func (s *readSwitchStore) HasProject(ctx context.Context, id string) (bool, error) {
	s.lookups.Add(1)
	return s.Store.HasProject(ctx, id)
}

func (s *readSwitchStore) Launch(ctx context.Context) (string, string, error) {
	s.launches.Add(1)
	return s.Store.Launch(ctx)
}

func (s *readSwitchStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	s.aggregates.Add(1)
	return s.Store.Aggregate(ctx, f)
}

func (s *readSwitchStore) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	s.sums.Add(1)
	return s.Store.Sums(ctx, f)
}

func TestHTTPReadSwitchTakesEffectAfterSuccessfulReads(t *testing.T) {
	fixed := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db := &readSwitchStore{Store: memory.New()}
	reads := totals.New(db, func() time.Time { return fixed }, nil)
	limiter := limits.New(func() time.Time { return fixed })
	enabled := httptest.NewServer(&Handler{Reads: reads, ReadsAccepted: true, BadgeReadsAccepted: true, Limits: limiter, Logs: &logx.Counters{}})
	defer enabled.Close()
	disabled := httptest.NewServer(&Handler{Reads: reads, Limits: limiter, Logs: &logx.Counters{}})
	defer disabled.Close()
	type response struct {
		status int
		header http.Header
		body   []byte
	}
	request := func(server *httptest.Server, method, path string) response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response{res.StatusCode, res.Header, body}
	}
	assertError := func(got response, status int) {
		t.Helper()
		if got.status != status || got.header.Get("Cache-Control") != "no-store" || len(got.body) != 0 {
			t.Fatalf("status=%d cache=%q body=%q, want %d with no-store and empty body", got.status, got.header.Get("Cache-Control"), got.body, status)
		}
	}
	badge := "/b/" + strings.Repeat("a", 26)
	for _, path := range []string{"/v1/totals", badge + ".svg", badge + ".json"} {
		assertError(request(disabled, http.MethodGet, path), http.StatusGone)
	}
	for _, path := range []string{"/v1/totals", badge + ".svg"} {
		got := request(disabled, http.MethodPost, path)
		assertError(got, http.StatusMethodNotAllowed)
		if got.header.Get("Allow") != http.MethodGet {
			t.Fatalf("%s: Allow=%q", path, got.header.Get("Allow"))
		}
	}
	assertError(request(disabled, http.MethodGet, "/b/invalid.svg"), http.StatusNotFound)
	assertError(request(disabled, http.MethodPost, "/b/invalid.svg"), http.StatusNotFound)
	if db.launches.Load() != 0 || db.aggregates.Load() != 0 || db.sums.Load() != 0 || db.lookups.Load() != 0 {
		t.Fatal("disabled cold reads reached backend")
	}
	for _, path := range []string{"/v1/totals", badge + ".svg"} {
		got := request(enabled, http.MethodGet, path)
		if got.status != http.StatusOK || got.header.Get("Cache-Control") != "no-store" || len(got.body) == 0 {
			t.Fatalf("enabled %s: status=%d cache=%q", path, got.status, got.header.Get("Cache-Control"))
		}
	}
	launches, aggregates, sums, lookups := db.launches.Load(), db.aggregates.Load(), db.sums.Load(), db.lookups.Load()
	if launches == 0 || lookups != 1 || aggregates != 0 || sums != 0 {
		t.Fatalf("reads did not reach backend: launches=%d aggregates=%d sums=%d lookups=%d", launches, aggregates, sums, lookups)
	}
	for _, path := range []string{"/v1/totals", badge + ".svg", badge + ".json"} {
		assertError(request(disabled, http.MethodGet, path), http.StatusGone)
	}
	if db.launches.Load() != launches || db.aggregates.Load() != aggregates || db.sums.Load() != sums || db.lookups.Load() != lookups {
		t.Fatal("disabled reads reached backend")
	}
	for _, take := range []func() bool{limiter.Totals, limiter.Badge} {
		// One enabled totals request and one badge cache miss. Disabled reads and cache hits spend nothing.
		for i := range 299 {
			if !take() {
				t.Fatalf("refresh token %d missing", i)
			}
		}
		if take() {
			t.Fatal("wrong quota usage for enabled and disabled reads")
		}
	}
}

func TestPublicReadCORS(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	badge := "/b/" + strings.Repeat("a", 26)
	paths := []string{"/v1/totals", badge + ".svg"}
	for _, tc := range []struct {
		name   string
		status int
		setup  func(*Handler)
	}{
		{"ok", http.StatusOK, func(*Handler) {}},
		{"disabled", http.StatusGone, func(h *Handler) { h.ReadsAccepted = false; h.BadgeReadsAccepted = false }},
		{"limited", http.StatusTooManyRequests, func(h *Handler) {
			for range 300 {
				if !h.Limits.Totals() || !h.Limits.Badge() {
					t.Fatal("could not exhaust read limits")
				}
			}
		}},
		{"unavailable", http.StatusServiceUnavailable, func(h *Handler) { h.Reads = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{
				Reads:              totals.New(memory.New(), func() time.Time { return now }, nil),
				ReadsAccepted:      true,
				BadgeReadsAccepted: true,
				Limits:             limits.New(func() time.Time { return now }),
				Logs:               &logx.Counters{},
			}
			tc.setup(h)
			server := httptest.NewServer(h)
			defer server.Close()
			for _, path := range paths {
				req, err := http.NewRequest(http.MethodGet, server.URL+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Origin", "https://stoop.build")
				res, err := server.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != tc.status || res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Header.Get("Access-Control-Allow-Credentials") != "" {
					t.Fatalf("%s: status=%d origin=%q credentials=%q", path, res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"), res.Header.Get("Access-Control-Allow-Credentials"))
				}
			}
		})
	}
}

func TestTotalsAndBadgesHaveSeparateSwitches(t *testing.T) {
	h := &Handler{Reads: totals.New(memory.New(), nil, nil), ReadsAccepted: true, BadgeReadsAccepted: false, Limits: limits.New(nil), Logs: &logx.Counters{}}
	for path, want := range map[string]int{"/v1/totals": http.StatusOK, "/b/" + strings.Repeat("a", 26) + ".svg": http.StatusGone} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", path, w.Code, want)
		}
	}
}

func TestBadgeRefreshQuotaDoesNotDrainTotals(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	limiter := limits.New(func() time.Time { return now })
	for range 300 {
		if !limiter.Badge() {
			t.Fatal("badge quota exhausted early")
		}
	}
	h := &Handler{Reads: totals.New(memory.New(), func() time.Time { return now }, nil), ReadsAccepted: true, BadgeReadsAccepted: true, Limits: limiter, Logs: &logx.Counters{}}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b/"+strings.Repeat("a", 26)+".svg", nil))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("badge status=%d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/totals", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("totals status=%d after badge quota exhausted", w.Code)
	}
}

func TestCORSExcludedFromOtherRoutesAndMethods(t *testing.T) {
	h := &Handler{Limits: limits.New(nil), Logs: &logx.Counters{}}
	server := httptest.NewServer(h)
	defer server.Close()
	badge := "/b/" + strings.Repeat("a", 26)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodPost, "/v1/totals", http.StatusMethodNotAllowed},
		{http.MethodHead, "/v1/totals", http.StatusMethodNotAllowed},
		{http.MethodOptions, badge + ".svg", http.StatusMethodNotAllowed},
		{http.MethodPost, badge + ".json", http.StatusMethodNotAllowed},
		{http.MethodGet, "/b/invalid.svg", http.StatusNotFound},
		{http.MethodGet, "/b/" + strings.Repeat("A", 26) + ".json", http.StatusNotFound},
		{http.MethodGet, badge + ".png", http.StatusNotFound},
		{http.MethodGet, badge + ".svg/extra", http.StatusNotFound},
		{http.MethodGet, "/v1/totals/extra", http.StatusNotFound},
		{http.MethodGet, "/unknown", http.StatusNotFound},
		{http.MethodPost, "/v1/reports", http.StatusGone},
		{http.MethodPost, "/v1/claim", http.StatusGone},
		{http.MethodPost, "/v1/delete", http.StatusGone},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, server.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", "https://stoop.build")
			res, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != tc.status || res.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("status=%d origin=%q", res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"))
			}
		})
	}
}
