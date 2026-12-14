package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type failedBadgeStore struct{ store.Store }

func (failedBadgeStore) Aggregate(context.Context, store.Filter) (store.Agg, error) {
	return store.Agg{}, store.ErrUnavailable
}

func TestBadgeErrorsMatchForKnownAndUnknown(t *testing.T) {
	base := memory.New()
	known := strings.Repeat("a", 26)
	unknown := strings.Repeat("b", 26)
	if err := base.Update(context.Background(), func(tx store.Tx) error { return tx.PutProject(store.Project{ID: known}) }); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Reads: totals.New(failedBadgeStore{base}, nil, []string{known}), Limits: limits.New(nil), Logs: &logx.Counters{}, ReadsAccepted: true, BadgeReadsAccepted: true}
	request := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b/"+id+".svg", nil))
		return w
	}
	a, b := request(known), request(unknown)
	if a.Code != 503 || b.Code != 503 || a.Body.String() != b.Body.String() || a.Header().Get("Cache-Control") != "no-store" || b.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("badge error paths differ")
	}
}
