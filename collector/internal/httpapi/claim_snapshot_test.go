package httpapi

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

func snapshotFixture(t *testing.T, clock *readClock) (*Handler, *countingAuthStore, string) {
	t.Helper()
	key := make([]byte, 32)
	project, err := identity.RepositoryIDProject(testIdentity().RepositoryID)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.PKey(key, project)
	if err != nil {
		t.Fatal(err)
	}
	db := &countingAuthStore{Store: memory.New()}
	h := &Handler{
		ClaimVerifier: staticVerifier{}, Store: db, Key: key, ReportPolicy: testPolicy(),
		Limits: limits.New(clock.Now), Logs: &logx.Counters{}, Reads: totals.New(db, clock.Now, nil),
		ClaimRouteAccepted: true, BadgeReadsAccepted: true,
	}
	return h, db, id
}

func snapshotRequest(h *Handler) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/claim", nil)
	r.Header.Set("Authorization", "Bearer e30.e30.AA")
	r.Header.Set("X-Stoop-Badge-Snapshot", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The project lookup crosses UTC midnight before the aggregate can start.
type midnightLookup struct {
	store.Store
	clock *readClock
}

func (s midnightLookup) HasProject(ctx context.Context, id string) (bool, error) {
	s.clock.now = s.clock.now.Add(time.Second)
	return s.Store.HasProject(ctx, id)
}

func TestClaimSnapshotSharesDatedBadgeAggregate(t *testing.T) {
	start := time.Date(2026, 12, 1, 15, 59, 59, 0, time.FixedZone("west", -8*3600))
	clock := &readClock{start}
	h, db, id := snapshotFixture(t, clock)
	h.Reads = totals.New(midnightLookup{db, clock}, clock.Now, nil)
	if err := db.Store.Update(t.Context(), func(tx store.Tx) error {
		for i, j := range []store.Job{
			{PKey: id, Source: store.CI, Day: "2026-11-02", Counters: schema.Counters{SavedMS: 900_000}},
			{PKey: id, Source: store.CI, Day: "2026-11-03", Counters: schema.Counters{OverheadMS: 24_000}},
			{PKey: id, Source: store.CI, Day: "2026-12-02", Counters: schema.Counters{SavedMS: 14_000, OverheadMS: 2_000}},
			{PKey: id, Source: store.CI, Day: "2026-12-03", Counters: schema.Counters{SavedMS: 48_000}},
			{PKey: id, Source: store.Developer, Day: "2026-12-02", Counters: schema.Counters{SavedMS: 300_000}},
			{PKey: "other", Source: store.CI, Day: "2026-12-02", Counters: schema.Counters{SavedMS: 600_000}},
		} {
			j.ID = fmt.Sprint(i)
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		return tx.PutProject(store.Project{ID: id})
	}); err != nil {
		t.Fatal(err)
	}
	if w := authRequest(h, "/v1/claim", "e30.e30.AA"); w.Code != 200 || w.Body.String() != `{"badge":"`+id+`"}` || db.calls != 0 {
		t.Fatalf("normal claim: status=%d store calls=%d", w.Code, db.calls)
	}
	checkSVG := func(net int64) {
		t.Helper()
		want, err := badge.SVG("ci", &net)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/b/"+id+".svg", nil)
		r.Header.Set("X-Stoop-Badge-Snapshot", "1")
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || !bytes.Equal(w.Body.Bytes(), want) {
			t.Fatalf("public SVG differs for net %d: status=%d", net, w.Code)
		}
	}
	checkClaim := func(when time.Time, net int64) {
		t.Helper()
		w := snapshotRequest(h)
		want := fmt.Sprintf(`{"badge_snapshot":{"as_of":%d,"jobs":2,"net_saved_ms":%d}}`, when.Unix(), net)
		if w.Code != 200 || w.Body.String() != want || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("want %s, got status=%d body bytes=%d headers=%v", want, w.Code, w.Body.Len(), w.Header())
		}
	}
	// Nov 3 through Dec 2, inclusive. The claim must not re-date the cached image.
	checkSVG(-12_000)
	clock.now = clock.now.Add(20 * time.Second)
	checkClaim(start.Add(time.Second), -12_000)
	if db.calls != 2 {
		t.Fatalf("SVG then claim: %d store calls, want one lookup and one sum", db.calls)
	}
	// After expiry the claim populates the next UTC day's cache for the SVG.
	clock.now = start.AddDate(0, 0, 1)
	checkClaim(start.AddDate(0, 0, 1).Add(time.Second), 60_000)
	checkSVG(60_000)
	if db.calls != 4 {
		t.Fatalf("two refreshes: %d store calls, want four", db.calls)
	}
}

func TestClaimSnapshotRefreshIndependentOfPublicBadgeQuota(t *testing.T) {
	clock := &readClock{time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	h, db, id := snapshotFixture(t, clock)
	if err := db.Store.Update(t.Context(), func(tx store.Tx) error {
		if err := tx.PutProject(store.Project{ID: id}); err != nil {
			return err
		}
		return tx.PutJob(store.Job{ID: "job", PKey: id, Source: store.CI, Day: "2026-12-02", Counters: schema.Counters{Checks: 1}})
	}); err != nil {
		t.Fatal(err)
	}
	for range 300 {
		if !h.Limits.Badge() {
			t.Fatal("public badge quota exhausted early")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b/"+id+".svg", nil))
	if w.Code != http.StatusTooManyRequests || db.calls != 0 {
		t.Fatalf("public badge: status=%d store calls=%d", w.Code, db.calls)
	}
	w = snapshotRequest(h)
	want := fmt.Sprintf(`{"badge_snapshot":{"as_of":%d,"jobs":1,"net_saved_ms":0}}`, clock.now.Unix())
	if w.Code != http.StatusOK || w.Body.String() != want || db.calls != 2 {
		t.Fatalf("verified claim: status=%d body=%q store calls=%d", w.Code, w.Body.String(), db.calls)
	}
}

func TestClaimSnapshotRefusalsHaveNoBody(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  int
		setup func(*Handler)
	}{
		{"disabled claim", 410, func(h *Handler) { h.ClaimRouteAccepted = false }},
		{"denied owner", 410, func(h *Handler) { h.ReportPolicy, _ = ParseDenied("owner:42") }},
		{"disabled badges", 410, func(h *Handler) { h.BadgeReadsAccepted = false }},
		{"no reader", 503, func(h *Handler) { h.Reads = nil }},
		{"auth limit", 429, func(h *Handler) {
			for range 30 {
				if !h.Limits.Auth(t.Context()) {
					t.Fatal("auth capacity exhausted before test")
				}
				h.Limits.FinishAuth(false)
			}
		}},
		{"lookup failure", 503, func(h *Handler) { h.Reads = totals.New(failedBadgeLookupStore{h.Store}, nil, nil) }},
		{"sum failure", 503, func(h *Handler) { h.Reads = totals.New(failedBadgeStore{h.Store}, nil, nil) }},
		{"unknown project", 204, func(h *Handler) { h.Reads = totals.New(memory.New(), nil, nil) }},
		{"no jobs", 204, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, id := snapshotFixture(t, &readClock{time.Unix(1_800_000_000, 0)})
			if err := db.Store.Update(t.Context(), func(tx store.Tx) error { return tx.PutProject(store.Project{ID: id}) }); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(h)
			}
			w := snapshotRequest(h)
			if w.Code != tc.code || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d body bytes=%d headers=%v", w.Code, w.Body.Len(), w.Header())
			}
			if (tc.code == 410 || tc.code == 429) && db.calls != 0 {
				t.Fatalf("refused request made %d store calls", db.calls)
			}
		})
	}
}
