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
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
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

func (s *blockedBadges) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	if f.PKey != "" {
		s.started <- struct{}{}
		select {
		case <-s.release:
		case <-ctx.Done():
			return store.Agg{}, ctx.Err()
		}
	}
	return s.Store.Aggregate(ctx, f)
}
func TestTotalsRemainAvailableAfterAbandonedBadgeRequests(t *testing.T) {
	backend := &blockedBadges{Store: memory.New(), started: make(chan struct{}, 8), release: make(chan struct{})}
	h := &Handler{Ingest: ingest.New(backend, make([]byte, 32), nil), Reads: totals.New(backend, nil), Limits: limits.New(nil), Logs: &logx.Counters{}, ReportsAccepted: true, ReadsAccepted: true}
	server := httptest.NewServer(h)
	defer server.Close()
	defer close(backend.release)
	report := schema.Report{V: 1, Source: schema.GitHubActions, Report: strings.Repeat("1", 32), Seq: 1, Project: strings.Repeat("a", 64), Counters: schema.Counters{Checks: 1}}
	payload, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	res, err := server.Client().Post(server.URL+"/v1/reports", "application/json", bytes.NewReader(payload))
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
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/b/"+strings.Repeat(ch, 26)+".json", nil)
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
	for range 3 {
		select {
		case <-backend.started:
		case <-time.After(time.Second):
			t.Fatal("badge backend did not start")
		}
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
