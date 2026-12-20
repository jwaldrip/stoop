package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type blockedBadges struct {
	store.Store
	started chan struct{}
	release chan struct{}
}

// Sums is the badge read, so blocking it blocks badges and leaves the global
// totals aggregate to the embedded store.
func (s *blockedBadges) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	s.started <- struct{}{}
	select {
	case <-s.release:
	case <-ctx.Done():
		return store.Sums{}, ctx.Err()
	}
	return s.Store.Sums(ctx, f)
}

func TestTotalsRemainAvailableAfterAbandonedBadgeRequests(t *testing.T) {
	backend := &blockedBadges{Store: memory.New(), started: make(chan struct{}, 8), release: make(chan struct{})}
	if err := backend.Update(context.Background(), func(tx store.Tx) error {
		for _, ch := range []string{"a", "b", "c"} {
			if err := tx.PutProject(store.Project{ID: strings.Repeat(ch, 26)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h := fixture()
	h.Ingest = ingest.New(backend, make([]byte, 32), nil)
	h.Reads = totals.New(backend, nil, nil)
	h.ReadsAccepted = true
	h.BadgeReadsAccepted = true
	server := httptest.NewServer(h)
	defer server.Close()
	defer close(backend.release)
	payload := sample(schema.GitHubActions)
	reportReq, err := http.NewRequest(http.MethodPost, server.URL+"/v1/reports", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	reportReq.Header.Set("Content-Type", "application/json")
	reportReq.Header.Set("Authorization", "Bearer aaa.bbb.ccc")
	res, err := server.Client().Do(reportReq)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("report status=%d", res.StatusCode)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, ch := range []string{"a", "b", "c"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/b/"+strings.Repeat(ch, 26)+".svg", nil)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			res, err := server.Client().Do(req)
			if err == nil {
				res.Body.Close()
			}
		}()
	}
	select {
	case <-backend.started:
	case <-time.After(time.Second):
		t.Fatal("badge backend did not start")
	}
	cancel()
	reqCtx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, server.URL+"/v1/totals", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body struct {
		V int `json:"v"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || body.V != 1 {
		t.Fatalf("status=%d v=%d", res.StatusCode, body.V)
	}
}
