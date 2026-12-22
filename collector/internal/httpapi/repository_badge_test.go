package httpapi

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

type badgeTestVerifier struct{}

func (badgeTestVerifier) Verify(_ context.Context, token string) error {
	if token != "e30.e30.AA" {
		return oidc.ErrInvalid
	}
	return nil
}

func serviceBadgeRequest(h *Handler, method, path, body, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("X-Stoop-Service-Token", token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRepositoryBadgeSharesSVGSnapshot(t *testing.T) {
	clock := &readClock{time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	h, db, id := snapshotFixture(t, clock)
	h.BadgeServiceVerifier = badgeTestVerifier{}
	if err := db.Store.Update(t.Context(), func(tx store.Tx) error {
		if err := tx.PutProject(store.Project{ID: id}); err != nil {
			return err
		}
		return tx.PutJob(store.Job{ID: "job", PKey: id, Source: store.CI, Day: "2026-12-02", Counters: schema.Counters{SavedMS: 120_000, OverheadMS: 15_000}})
	}); err != nil {
		t.Fatal(err)
	}

	svg := httptest.NewRecorder()
	h.ServeHTTP(svg, httptest.NewRequest(http.MethodGet, "/b/"+id+".svg", nil))
	net := int64(105_000)
	want, err := badge.SVG("ci", &net)
	if err != nil || svg.Code != http.StatusOK || !bytes.Equal(svg.Body.Bytes(), want) {
		t.Fatal("unexpected public SVG")
	}
	clock.now = clock.now.Add(20 * time.Second)
	w := serviceBadgeRequest(h, http.MethodPost, "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AA")
	body := fmt.Sprintf(`{"badge_snapshot":{"as_of":%d,"jobs":1,"net_saved_ms":105000}}`, clock.now.Add(-20*time.Second).Unix())
	if w.Code != 200 || w.Body.String() != body || db.calls != 2 {
		t.Fatalf("status=%d body=%q calls=%d", w.Code, w.Body.String(), db.calls)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("unexpected response headers")
	}
}

func TestRepositoryBadgeAuthBudgetIsIndependent(t *testing.T) {
	clock := &readClock{time.Unix(1_800_000_000, 0)}
	h, _, _ := snapshotFixture(t, clock)
	h.BadgeServiceVerifier = badgeTestVerifier{}
	for i := range 60 {
		w := serviceBadgeRequest(h, http.MethodPost, "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AB")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("failed verification %d: status=%d", i, w.Code)
		}
	}
	w := serviceBadgeRequest(h, http.MethodPost, "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AB")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("service auth limit: status=%d", w.Code)
	}
	if claim := authRequest(h, "/v1/claim", "e30.e30.AA"); claim.Code != http.StatusOK {
		t.Fatalf("service failures blocked GitHub claim: status=%d", claim.Code)
	}
	clock.now = clock.now.Add(time.Minute)
	w = serviceBadgeRequest(h, http.MethodPost, "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AB")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("service auth did not refill: status=%d", w.Code)
	}
}

func TestGitHubAuthFailuresDoNotBlockRepositoryBadge(t *testing.T) {
	h, _, _ := snapshotFixture(t, &readClock{time.Unix(1_800_000_000, 0)})
	h.BadgeServiceVerifier = badgeTestVerifier{}
	for range 30 {
		if !h.Limits.Auth(t.Context()) {
			t.Fatal("GitHub authentication refused early")
		}
		h.Limits.FinishAuth(false)
	}
	w := serviceBadgeRequest(h, http.MethodPost, "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AA")
	if w.Code != http.StatusNoContent {
		t.Fatalf("GitHub failures blocked service read: status=%d", w.Code)
	}
}

func TestRepositoryBadgeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body, token string
		status                          int
		setup                           func(*Handler)
	}{
		{"method", "GET", "/v1/repository-badge", "", "e30.e30.AA", 405, nil},
		{"wrong route", "POST", "/v1/repository-badge/", "", "e30.e30.AA", 404, nil},
		{"missing token", "POST", "/v1/repository-badge", `{"repository_id":"1296269"}`, "", 401, nil},
		{"wrong token", "POST", "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AB", 401, nil},
		{"disabled", "POST", "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AA", 410, func(h *Handler) { h.BadgeReadsAccepted = false }},
		{"zero id", "POST", "/v1/repository-badge", `{"repository_id":"0"}`, "e30.e30.AA", 400, nil},
		{"numeric id", "POST", "/v1/repository-badge", `{"repository_id":123}`, "e30.e30.AA", 400, nil},
		{"noncanonical id", "POST", "/v1/repository-badge", `{"repository_id":"01"}`, "e30.e30.AA", 400, nil},
		{"duplicate id", "POST", "/v1/repository-badge", `{"repository_id":"1","repository_id":"2"}`, "e30.e30.AA", 400, nil},
		{"extra field", "POST", "/v1/repository-badge", `{"repository_id":"1","other":1}`, "e30.e30.AA", 400, nil},
		{"service auth quota", "POST", "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AA", 429, func(h *Handler) {
			for range 60 {
				if !h.Limits.ServiceAuth(t.Context()) {
					t.Fatal("service authentication refused early")
				}
				h.Limits.FinishServiceAuth()
			}
		}},
		{"read quota", "POST", "/v1/repository-badge", `{"repository_id":"1296269"}`, "e30.e30.AA", 429, func(h *Handler) {
			for range 300 {
				h.Limits.ServiceBadge()
			}
		}},
		{"unknown repo", "POST", "/v1/repository-badge", `{"repository_id":"123456"}`, "e30.e30.AA", 204, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, _ := snapshotFixture(t, &readClock{time.Unix(1_800_000_000, 0)})
			h.BadgeServiceVerifier = badgeTestVerifier{}
			if tc.setup != nil {
				tc.setup(h)
			}
			w := serviceBadgeRequest(h, tc.method, tc.path, tc.body, tc.token)
			if w.Code != tc.status || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("status=%d bytes=%d headers=%v", w.Code, w.Body.Len(), w.Header())
			}
			if tc.status != 204 && db.calls != 0 {
				t.Fatalf("refused request made %d store calls", db.calls)
			}
		})
	}
}
