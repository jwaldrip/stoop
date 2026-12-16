package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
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

func TestRenderReportEscapesAndShowsTotals(t *testing.T) {
	body, err := renderReport([]byte(`{"last_30_days":{"from":"<script>","to":"2026-12-16","jobs":3,"jobs_skipping":2,"checks":7,"skipped":4,"saved_ms":100,"overhead_ms":120,"net_saved_ms":-20,"largest_saved_ms":50,"longest_unchanged_s":30}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"&lt;script&gt;", "3 jobs reported", "2 jobs skipped", "7 checks", "4 checks", "100 ms", "120 ms", "-20 ms", "50 ms", "30 seconds"} {
		if !strings.Contains(string(body), text) {
			t.Errorf("missing %q", text)
		}
	}
	if strings.Contains(string(body), "<script>") {
		t.Fatal("unescaped input")
	}
}

type countedReportStore struct {
	store.Store
	reads int
}

func (s *countedReportStore) HasProject(ctx context.Context, id string) (bool, error) {
	s.reads++
	return s.Store.HasProject(ctx, id)
}

func TestRepoReportEmptyAndDenied(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	base := memory.New()
	db := &countedReportStore{Store: base}
	denied, unknown, empty := strings.Repeat("a", 26), strings.Repeat("b", 26), strings.Repeat("c", 26)
	if err := base.Update(context.Background(), func(tx store.Tx) error { return tx.PutProject(store.Project{ID: empty}) }); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Reads: totals.New(db, func() time.Time { return now }, []string{denied}), Limits: limits.New(nil), Logs: &logx.Counters{}, BadgeReadsAccepted: true}
	get := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/r/"+id, nil))
		return w
	}
	d := get(denied)
	if db.reads != 0 {
		t.Fatal("denied handle read the store")
	}
	u, e := get(unknown), get(empty)
	if d.Code != 200 || u.Code != 200 || e.Code != 200 || d.Body.String() != u.Body.String() || u.Body.String() != e.Body.String() {
		t.Fatal("empty reports differ")
	}
	if !strings.Contains(d.Header().Get("Content-Type"), "text/html") || d.Header().Get("X-Robots-Tag") == "" || !strings.Contains(d.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("missing report security headers")
	}
}

func TestRepoReportUsesBadgeAggregates(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	id := strings.Repeat("d", 26)
	db := memory.New()
	if err := db.Update(context.Background(), func(tx store.Tx) error {
		if err := tx.PutProject(store.Project{ID: id}); err != nil {
			return err
		}
		return tx.PutJob(store.Job{ID: "job", PKey: id, Source: store.CI, Day: "2026-12-16", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 3, Skipped: 2, SavedMS: 100, OverheadMS: 20, LargestSavedMS: 80, LongestUnchangedS: 9}})
	}); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Reads: totals.New(db, func() time.Time { return now }, nil), Limits: limits.New(nil), Logs: &logx.Counters{}, BadgeReadsAccepted: true}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/r/"+id, nil))
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	for _, text := range []string{"1 jobs reported", "3 checks", "2 checks", "100 ms", "20 ms", "80 ms", "9 seconds"} {
		if !strings.Contains(w.Body.String(), text) {
			t.Errorf("missing %q", text)
		}
	}
}
