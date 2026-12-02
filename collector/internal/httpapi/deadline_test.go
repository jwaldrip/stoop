package httpapi

import (
	"context"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type stalledStore struct {
	store.Store
	cancelled chan struct{}
}

func (s stalledStore) Update(ctx context.Context, _ func(store.Tx) error) error {
	<-ctx.Done()
	close(s.cancelled)
	return store.ErrUnavailable
}
func TestReportDeadlineCancelsStalledStore(t *testing.T) {
	cancelled := make(chan struct{})
	h := fixture()
	h.Ingest = ingest.New(stalledStore{memory.New(), cancelled}, make([]byte, 32), nil)
	start := time.Now()
	w := request(h, sample(schema.GitHubActions), "application/json")
	if w.Code != 503 || time.Since(start) > 2*time.Second {
		t.Fatalf("status=%d elapsed=%s", w.Code, time.Since(start))
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("store context was not cancelled")
	}
}
