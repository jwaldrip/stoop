package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

func TestLegacyReportAndJSONNeverReadPrivateData(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	known, denied := strings.Repeat("a", 26), strings.Repeat("b", 26)
	empty, unknown := strings.Repeat("c", 26), strings.Repeat("d", 26)
	base := memory.New()
	if err := base.Update(context.Background(), func(tx store.Tx) error {
		for _, id := range []string{known, denied, empty} {
			if err := tx.PutProject(store.Project{ID: id}); err != nil {
				return err
			}
		}
		return tx.PutJob(store.Job{ID: "private-job", PKey: known, Source: store.CI, Day: "2026-12-16", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1234567, Skipped: 2, SavedMS: 9876543, OverheadMS: 20, LargestSavedMS: 9876543, LongestUnchangedS: 9}})
	}); err != nil {
		t.Fatal(err)
	}
	db := &readSwitchStore{Store: base}
	clock := func() time.Time { return now }
	reads := totals.New(db, clock, []string{denied})
	limiter := limits.New(clock)
	for range 300 {
		if !limiter.Badge() {
			t.Fatal("could not exhaust badge limiter")
		}
	}
	var baselineHTML, baselineJSON *httptest.ResponseRecorder
	for _, enabled := range []bool{true, false} {
		for _, configured := range []bool{true, false} {
			h := &Handler{Limits: limiter, Logs: &logx.Counters{}, BadgeReadsAccepted: enabled}
			if configured {
				h.Reads = reads
			}
			for _, id := range []string{known, denied, empty, unknown} {
				for _, tc := range []struct {
					path     string
					status   int
					baseline **httptest.ResponseRecorder
				}{
					{"/r/" + id + "?q=private-query-marker", http.StatusOK, &baselineHTML},
					{"/b/" + id + ".json", http.StatusGone, &baselineJSON},
				} {
					w := httptest.NewRecorder()
					h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
					if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
						t.Fatalf("%s: status=%d headers=%v", tc.path, w.Code, w.Header())
					}
					if *tc.baseline == nil {
						*tc.baseline = w
					} else if w.Code != (*tc.baseline).Code || w.Body.String() != (*tc.baseline).Body.String() || !reflect.DeepEqual(w.Header(), (*tc.baseline).Header()) {
						t.Fatalf("%s: response varies by handle or configuration", tc.path)
					}
				}
			}
		}
	}
	freshLimiter := limits.New(clock)
	h := &Handler{Reads: reads, Limits: freshLimiter, Logs: &logx.Counters{}, BadgeReadsAccepted: true}
	for _, path := range []string{"/r/" + known, "/b/" + known + ".json"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	}
	for i := range 300 {
		if !freshLimiter.Badge() {
			t.Fatalf("legacy requests spent badge token %d", i)
		}
	}
	if baselineJSON.Body.Len() != 0 {
		t.Fatal("retired JSON response must be empty")
	}
	if !strings.Contains(baselineHTML.Body.String(), `href="https://reports.stoop.build/"`) ||
		!strings.Contains(baselineHTML.Header().Get("Content-Security-Policy"), "form-action 'none'") {
		t.Fatal("legacy badges must link to the hosted chooser without accepting repository names here")
	}
	if !strings.Contains(baselineHTML.Body.String(), "Stoop") || !strings.Contains(baselineHTML.Header().Get("Content-Type"), "text/html") || baselineHTML.Header().Get("X-Robots-Tag") == "" || baselineHTML.Header().Get("Referrer-Policy") != "no-referrer" || baselineHTML.Header().Get("Content-Security-Policy") == "" || baselineHTML.Header().Get("Location") != "" {
		t.Fatalf("entry security headers missing: %v", baselineHTML.Header())
	}
	for _, forbidden := range []string{known, denied, empty, unknown, "private-query-marker", "1234567", "9876543", "jobs reported", "jobs_skipping", "saved_ms", "last_30_days"} {
		if strings.Contains(baselineHTML.Body.String(), forbidden) {
			t.Fatalf("entry contains private data %q", forbidden)
		}
	}
	if db.lookups.Load() != 0 || db.aggregates.Load() != 0 || db.sums.Load() != 0 || db.launches.Load() != 0 {
		t.Fatal("legacy endpoints read the store")
	}
	// The counter must detect a real badge read: otherwise the zero-read check is vacuous.
	h = &Handler{Reads: totals.New(db, clock, nil), Limits: limits.New(clock), Logs: &logx.Counters{}, BadgeReadsAccepted: true}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b/"+known+".svg", nil))
	if w.Code != http.StatusOK || db.lookups.Load() == 0 || db.sums.Load() == 0 {
		t.Fatalf("SVG negative control: status=%d lookups=%d sums=%d", w.Code, db.lookups.Load(), db.sums.Load())
	}
}

func TestLegacyHandleValidationAndMethods(t *testing.T) {
	h := &Handler{Logs: &logx.Counters{}}
	valid := strings.Repeat("a", 26)
	for _, path := range []string{"/r/" + valid, "/b/" + valid + ".json"} {
		for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodOptions} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet || w.Body.Len() != 0 {
				t.Fatalf("%s %s: status=%d", method, path, w.Code)
			}
		}
	}
	for _, path := range []string{"/r/invalid", "/r/" + strings.Repeat("A", 26), "/r/" + valid + "/extra", "/b/invalid.json"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != http.StatusNotFound || w.Body.Len() != 0 {
				t.Fatalf("%s %s: status=%d", method, path, w.Code)
			}
		}
	}
}
