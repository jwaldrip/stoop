package passes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type batchIndex struct {
	Index
	charges []int
	limit   time.Duration
	deny    bool
	reads   atomic.Int32
	read    func(context.Context, string, string, string, time.Time) (CandidatePage, error)
}

func (i *batchIndex) Allow(context.Context, string, time.Time) (bool, error) {
	i.charges = append(i.charges, 1)
	return !i.deny, nil
}

func (i *batchIndex) reserveRate(_ context.Context, _ string, now time.Time, units int, limit time.Duration, _ func() bool) (time.Time, bool, error) {
	i.charges = append(i.charges, units)
	i.limit = limit
	return now, !i.deny, nil
}

func (i *batchIndex) Candidates(ctx context.Context, repo, key, cursor string, now time.Time) (CandidatePage, error) {
	i.reads.Add(1)
	if i.read == nil {
		return CandidatePage{}, ErrInvalid
	}
	return i.read(ctx, repo, key, cursor, now)
}

func (i *batchIndex) Reserve(context.Context, string, string, int64, *int64, time.Time) (UploadReservation, error) {
	return UploadReservation{}, ErrQuota
}

func batchHandler(index Index) *Handler {
	now := time.Now().UTC()
	return &Handler{
		Enabled: true, Verifier: testVerifier{&now}, Index: index, Blobs: &GCS{},
		Allowlist: map[string]*int64{"42": nil}, Now: func() time.Time { return now },
	}
}

func batchRequest(ctx context.Context, method, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, method, "/v1/passes:batchCandidates", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer 42:11")
	return r
}

func batchEntries(n int) []candidateQuery {
	entries := make([]candidateQuery, n)
	for i := range entries {
		entries[i].Key = fmt.Sprint(i + 1)
		if i%2 != 0 {
			cursor := "s-" + idleHash(i)
			entries[i].Cursor = &cursor
		}
	}
	return entries
}

func batchResults(t *testing.T, w *httptest.ResponseRecorder, entries []candidateQuery) []map[string]json.RawMessage {
	t.Helper()
	var reply struct {
		Results []map[string]json.RawMessage `json:"results"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || len(reply.Results) != len(entries) {
		t.Fatalf("invalid batch response: status %d, %d results", w.Code, len(reply.Results))
	}
	for i, row := range reply.Results {
		key, _ := json.Marshal(entries[i].Key)
		cursor, _ := json.Marshal(entries[i].Cursor)
		if len(row) != 3 || !bytes.Equal(row["key"], key) || !bytes.Equal(row["cursor"], cursor) {
			t.Fatalf("bad result shape or identity at index %d", i)
		}
	}
	return reply.Results
}

func compareBatchPages(t *testing.T, h *Handler, repo string, entries []candidateQuery, w *httptest.ResponseRecorder) {
	t.Helper()
	for i, row := range batchResults(t, w, entries) {
		direct := idleRequest(t, h, repo, "POST", "/v1/passes:candidates", entries[i], 200)
		if !bytes.Equal(row["page"], bytes.TrimSpace(direct.Body.Bytes())) {
			t.Fatalf("batch and single page differ at index %d", i)
		}
	}
}

func TestBatchCandidates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entries := batchEntries(16)
		data, err := json.Marshal(map[string]any{"entries": entries})
		if err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		index := &batchIndex{}
		h := batchHandler(index)
		at := h.now()
		index.read = func(ctx context.Context, repo, key, cursor string, now time.Time) (CandidatePage, error) {
			<-release
			if repo != "42" || !now.Equal(at) {
				t.Error("candidate lookup used the wrong tenant or time")
			}
			page := CandidatePage{Candidates: []Candidate{{Pass: Pass{
				Origin: Origin{RunID: key, RunAttempt: 1}, ProofHash: strings.TrimPrefix(cursor, "s-"),
			}}}}
			if cursor != "" {
				next := "s-" + idleHash(20)
				page.NextCursor = &next
			}
			return page, nil
		}
		w := httptest.NewRecorder()
		go h.ServeHTTP(w, batchRequest(t.Context(), "POST", string(data)))
		synctest.Wait()
		inFlight := index.reads.Load()
		close(release)
		synctest.Wait()
		if inFlight != 4 || index.reads.Load() != 16 {
			t.Fatalf("started %d concurrent reads, %d total", inFlight, index.reads.Load())
		}
		if len(index.charges) != 1 || index.charges[0] != 16 || index.limit != time.Second {
			t.Fatalf("charges %v, wait limit %v", index.charges, index.limit)
		}
		compareBatchPages(t, h, "42", entries, w)
	})
}

func TestBatchRejectsInvalidRequests(t *testing.T) {
	big, err := json.Marshal(map[string]any{"entries": batchEntries(17)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, body string
		status             int
	}{
		{"malformed", "POST", `{`, 400},
		{"missing", "POST", `{}`, 400},
		{"empty", "POST", `{"entries":[]}`, 400},
		{"oversized batch", "POST", string(big), 400},
		{"duplicate", "POST", `{"entries":[{"key":"a"},{"key":"a","cursor":"s-` + idleHash(1) + `"}]}`, 400},
		{"key", "POST", `{"entries":[{"key":"a"},{"key":"../bad"}]}`, 400},
		{"cursor", "POST", `{"entries":[{"key":"a","cursor":""}]}`, 400},
		{"wrong type", "POST", `{"entries":[{"key":"a","cursor":1}]}`, 400},
		{"tenant", "POST", `{"entries":[{"key":"a"}],"tenant":"other"}`, 400},
		{"nested tenant", "POST", `{"entries":[{"key":"a","tenant":"other"}]}`, 400},
		{"extra value", "POST", `{"entries":[{"key":"a"}]} {}`, 400},
		{"method", "GET", `{}`, 405},
		{"body size", "POST", strings.Repeat(" ", int(MaxBodySize)+1), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index := &batchIndex{}
			w := httptest.NewRecorder()
			batchHandler(index).ServeHTTP(w, batchRequest(t.Context(), tc.method, tc.body))
			if w.Code != tc.status || len(index.charges) != 1 || index.charges[0] != 1 || index.reads.Load() != 0 {
				t.Fatalf("status %d, charges %v, reads %d", w.Code, index.charges, index.reads.Load())
			}
		})
	}
}

func TestBatchRefusals(t *testing.T) {
	index := &batchIndex{read: func(_ context.Context, _, key, _ string, _ time.Time) (CandidatePage, error) {
		switch key {
		case "bad":
			return CandidatePage{}, fmt.Errorf("stored row: %w", ErrInvalid)
		case "missing":
			return CandidatePage{}, ErrNotFound
		default:
			return CandidatePage{Candidates: []Candidate{}}, nil
		}
	}}
	w := httptest.NewRecorder()
	batchHandler(index).ServeHTTP(w, batchRequest(t.Context(), "POST", `{"entries":[{"key":"bad"},{"key":"ok"},{"key":"missing"}]}`))
	rows := batchResults(t, w, []candidateQuery{{Key: "bad"}, {Key: "ok"}, {Key: "missing"}})
	if string(rows[0]["refusal"]) != `"invalid"` || string(rows[1]["page"]) != `{"candidates":[],"next_cursor":null}` || string(rows[2]["refusal"]) != `"unavailable"` {
		t.Fatalf("unexpected refusal or page: %s", w.Body)
	}
}

func TestBatchSealedProjection(t *testing.T) {
	origin := validCheckoutOrigin()
	page := CandidatePage{Candidates: []Candidate{{Pass: Pass{Origin: origin}, Producers: []Producer{{Origin: origin}}}}}
	h := batchHandler(checkoutIndex{page: page})
	h.Sealed, h.Blobs = true, &GCS{Sealed: true}
	entries := []candidateQuery{{Key: "sk1-" + idleHash(1)}}
	w := idleRequest(t, h, "42", "POST", batchCandidatesPath, map[string]any{"entries": entries}, 200)
	compareBatchPages(t, h, "42", entries, w)
	if strings.Count(w.Body.String(), `"pr_checkout"`) != 2 || strings.Contains(w.Body.String(), origin.Actor) {
		t.Fatal("unexpected sealed checkout projection")
	}
	withEnvironment := []candidateQuery{{Key: entries[0].Key, Environment: "je-" + idleHash(2)}}
	w = idleRequest(t, h, "42", "POST", batchCandidatesPath, map[string]any{"entries": withEnvironment}, 200)
	batchResults(t, w, withEnvironment)
	idleRequest(t, h, "42", "POST", batchCandidatesPath, map[string]any{"entries": batchEntries(1)}, 400)
	// A single-unit-only index must never serve two pages for one token.
	entries = append(entries, candidateQuery{Key: "sk1-" + idleHash(2)})
	if w := idleRequest(t, h, "42", "POST", batchCandidatesPath, map[string]any{"entries": entries}, 503); w.Body.Len() != 0 {
		t.Fatal("unavailable weighted admission returned a partial response")
	}
}

func TestBatchCancellationDiscardsCompletedPages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		index := &batchIndex{read: func(ctx context.Context, _, key, _ string, _ time.Time) (CandidatePage, error) {
			if key == "slow" {
				<-ctx.Done()
				return CandidatePage{}, ctx.Err()
			}
			return CandidatePage{Candidates: []Candidate{}}, nil
		}}
		w := httptest.NewRecorder()
		go batchHandler(index).ServeHTTP(w, batchRequest(ctx, "POST", `{"entries":[{"key":"ok"},{"key":"slow"}]}`))
		synctest.Wait()
		cancel()
		synctest.Wait()
		if index.reads.Load() != 2 || w.Code != 503 || w.Body.Len() != 0 {
			t.Fatalf("canceled batch: %d reads, status %d, %d bytes", index.reads.Load(), w.Code, w.Body.Len())
		}
	})
}

func TestBatchOversizedResponse(t *testing.T) {
	// Reuse the same page to cross the frame boundary without large fixtures.
	page := CandidatePage{Candidates: make([]Candidate, 16)}
	run := strings.Repeat("1", 32<<10)
	for i := range page.Candidates {
		page.Candidates[i].Origin.RunID = run
	}
	index := &batchIndex{read: func(context.Context, string, string, string, time.Time) (CandidatePage, error) {
		return page, nil
	}}
	w := idleRequest(t, batchHandler(index), "42", "POST", batchCandidatesPath, map[string]any{"entries": batchEntries(16)}, 503)
	if w.Body.Len() != 0 {
		t.Fatal("oversized response returned partial results")
	}
}

func TestPreRouteRefusalMarkers(t *testing.T) {
	index := &batchIndex{deny: true}
	h := batchHandler(index)
	check := func(w *httptest.ResponseRecorder, marker string) {
		t.Helper()
		if w.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(w.Body.String()) != `{"refusal":"`+marker+`"}` {
			t.Fatalf("expected marker %s on status %d, got %q", marker, w.Code, w.Body)
		}
	}
	h.Enabled = false
	idleRequest(t, h, "42", "POST", batchCandidatesPath, nil, 410)
	h.Enabled = true
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", batchCandidatesPath, nil))
	if w.Code != 401 {
		t.Fatalf("unauthenticated batch: %d", w.Code)
	}
	for _, path := range []string{"/v1/passes:candidates", batchCandidatesPath} {
		check(idleRequest(t, h, "43", "POST", path, nil, 404), "tenant")
	}
	if len(index.charges) != 0 {
		t.Fatal("unverified or unlisted tenant spent a token")
	}
	for _, body := range []string{`{`, `{"entries":[{"key":"first"},{"key":"second"}]}`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, batchRequest(t.Context(), "POST", body))
		if w.Code != 429 {
			t.Fatalf("refused batch: %d", w.Code)
		}
		check(w, "admission")
	}
	check(idleRequest(t, h, "42", "PUT", "/v1/passes", nil, 429), "admission")
	if w := idleRequest(t, h, "42", "POST", "/v1/contradictions", nil, 429); w.Body.Len() != 0 {
		t.Fatal("invalid veto marked as retryable")
	}
	index.deny = false
	h.Allowlist["42"] = new(int64(1))
	h.Blobs = &sealedBlobs{}
	if w := idleRequest(t, h, "42", "POST", "/v1/blobs:missing", map[string]any{"hash": idleHash(1), "size": 1}, 429); w.Body.Len() != 0 {
		t.Fatal("upload quota marked as retryable")
	}
	if index.reads.Load() != 0 {
		t.Fatal("lookup ran despite refusal")
	}
}
