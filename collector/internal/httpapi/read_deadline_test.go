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
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type stalledReadStore struct {
	store.Store
	cancelled chan struct{}
}

func (s stalledReadStore) Aggregate(ctx context.Context, _ store.Filter) (store.Agg, error) {
	<-ctx.Done()
	close(s.cancelled)
	return store.Agg{}, store.ErrUnavailable
}

func TestReadDeadlineCancelsStalledBackend(t *testing.T) {
	cancelled := make(chan struct{})
	base := memory.New()
	handle := strings.Repeat("a", 26)
	if err := base.Update(context.Background(), func(tx store.Tx) error { return tx.PutProject(store.Project{ID: handle}) }); err != nil {
		t.Fatal(err)
	}
	db := stalledReadStore{base, cancelled}
	h := &Handler{Reads: totals.New(db, nil, nil), Limits: limits.New(nil), Logs: &logx.Counters{}, ReadsAccepted: true, BadgeReadsAccepted: true}
	w := httptest.NewRecorder()
	start := time.Now()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b/"+strings.Repeat("a", 26)+".svg", nil))
	if w.Code != 503 || time.Since(start) > 3*time.Second {
		t.Fatalf("status=%d elapsed=%s", w.Code, time.Since(start))
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("backend was not cancelled")
	}
}
