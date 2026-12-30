package passes

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func TestUncappedAdmissionNeedsNoDatastoreOrWaitSlot(t *testing.T) {
	// No client: even a read of a legacy rate bucket would fail.
	store := &Firestore{}
	ctx, now := t.Context(), time.Now().UTC()
	if ok, err := store.Allow(ctx, "42", now); err != nil || !ok {
		t.Fatalf("request refused: %v", err)
	}
	if ok, err := store.AllowUse(ctx, "42", now); err != nil || !ok {
		t.Fatalf("use refused: %v", err)
	}
	at, ok, err := store.reserveRate(ctx, "42", now, maxBatchKeys, ordinaryWait, func() bool {
		t.Fatal("uncapped batch requested a wait slot")
		return false
	})
	if err != nil || !ok || !at.Equal(now) {
		t.Fatalf("batch admission: %v at %v, error %v", ok, at, err)
	}
}

// Keep immediate admissions in flight while another tenant needs a refill.
type overlappingIndex struct {
	Index
	entered chan struct{}
	release chan struct{}
}

func (i *overlappingIndex) reserveRate(ctx context.Context, repo string, now time.Time, units int, limit time.Duration, claim func() bool) (time.Time, bool, error) {
	if repo == "busy" {
		i.entered <- struct{}{}
		select {
		case <-i.release:
			return now, true, nil
		case <-ctx.Done():
			return now, false, ctx.Err()
		}
	}
	// A Firestore transaction can invoke the callback more than once.
	return now.Add(100 * time.Millisecond), claim() && claim(), nil
}

func TestImmediateAdmissionsDoNotUseWaitSlots(t *testing.T) {
	index := &overlappingIndex{entered: make(chan struct{}, ordinarySlots), release: make(chan struct{})}
	h := &Handler{Index: index}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r := httptest.NewRequest("POST", "/v1/passes:candidates", nil)
	now := time.Now().UTC()
	id := ciauth.Identity{Tenant: "busy", ExpiresAt: now.Add(time.Hour).Unix()}
	done := make(chan int, ordinarySlots)
	for range ordinarySlots {
		go func() {
			_, code := h.admit(ctx, r, id, now, 1)
			done <- code
		}()
	}
	for range ordinarySlots {
		select {
		case <-index.entered:
		case <-ctx.Done():
			t.Fatal("immediate admission stalled")
		}
	}
	waiter := ciauth.Identity{Tenant: "empty", ExpiresAt: id.ExpiresAt}
	at, code := h.admit(ctx, r, waiter, now, 1)
	close(index.release)
	for range ordinarySlots {
		if status := <-done; status != 0 {
			t.Fatalf("immediate request refused: %d", status)
		}
	}
	if code != 0 || at.Before(now.Add(100*time.Millisecond)) || h.waiters != 0 {
		t.Fatalf("refill: status %d at %v, waiters %d", code, at.Sub(now), h.waiters)
	}
}

// Called with the loopback database from TestSharedPassEmulators.
func checkQueuedRequests(t *testing.T, db *firestore.Client, clock time.Time) {
	ctx := t.Context()
	store := &Firestore{Client: db, RequestsPerSecond: 10}
	const repo = "910"
	const lookup = "/v1/passes:candidates"
	key := map[string]string{"key": "queued"}
	veto := map[string]string{"key": "queued", "signature": "s-" + idleHash(3)}
	const vetoRoute = "/v1/contradictions"
	id := ciauth.Identity{Trusted: true, Tenant: repo, RunID: "11", RunAttempt: 1, ExpiresAt: clock.Add(time.Hour).Unix()}
	h := &Handler{Enabled: true, Verifier: verifierFunc(func(context.Context, string) (ciauth.Identity, error) {
		return id, nil
	}), Index: store, Blobs: &GCS{}, Allowlist: map[string]*int64{repo: nil}, Now: func() time.Time { return clock }}
	rate := store.repo(repo).Collection("quota").Doc("rate")
	prime := func(tokens float64, last time.Time) {
		t.Helper()
		if _, err := rate.Set(ctx, map[string]any{"tokens": tokens, "last": last}); err != nil {
			t.Fatal(err)
		}
	}
	checkEmpty := func(last time.Time) {
		t.Helper()
		var balance struct {
			Tokens float64   `firestore:"tokens"`
			Last   time.Time `firestore:"last"`
		}
		readIdleRow(t, rate, &balance)
		if balance.Tokens != 0 || !balance.Last.Equal(last) {
			t.Fatalf("unexpected balance %+v; want empty through %v", balance, last)
		}
	}

	// A page waiting for a fractional refill must be read at the new time,
	// so a pass which expired during the wait cannot be returned.
	start := clock
	prime(0.25, start)
	for i, ttl := range []time.Duration{50 * time.Millisecond, time.Hour} {
		p := Pass{Signature: "s-" + idleHash(i+1), ProofHash: idleHash(6), Origin: Origin{RunID: "11", RunAttempt: 1}}
		item := storedPass{Pass: p, Pathset: "ps-" + idleHash(7), Content: "c-" + idleHash(8), ExpireAt: start.Add(ttl)}
		if _, err := store.key(repo, key["key"]).Collection("passes").Doc(p.Signature).Set(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	h.pause = func(ctx context.Context, delay time.Duration) error {
		if delay != 75*time.Millisecond {
			t.Fatalf("fractional refill: %v", delay)
		}
		// Another process can reserve the next slot during this wait.
		when, ok, err := (&Firestore{Client: db, RequestsPerSecond: 10}).reserveRate(ctx, repo, clock, 1, ordinaryWait, nil)
		if err != nil || !ok || when.Sub(start) != 175*time.Millisecond {
			t.Fatalf("second reservation: %v %v %v", when, ok, err)
		}
		clock = clock.Add(delay)
		return nil
	}
	w := idleRequest(t, h, repo, "POST", lookup, key, 200)
	var page CandidatePage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Candidates) != 1 || page.Candidates[0].Pass.Signature != "s-"+idleHash(2) {
		t.Fatalf("post-wait candidates: %v %s", err, w.Body)
	}
	checkEmpty(start.Add(175 * time.Millisecond))

	// The ordinary queue is full. A veto gets a later slot, but neither
	// operation may spend the same refill or proceed before its slot.
	prime(0, clock.Add(time.Second))
	idleRequest(t, h, repo, "POST", lookup, key, 429)
	checkEmpty(clock.Add(time.Second))
	h.pause = func(_ context.Context, delay time.Duration) error {
		if delay != 1100*time.Millisecond {
			t.Fatalf("veto reservation: %v", delay)
		}
		clock = clock.Add(delay)
		return nil
	}
	idleRequest(t, h, repo, "POST", vetoRoute, veto, 204)
	checkEmpty(clock)

	// The token outlives the original request, but not its next possible slot.
	id.ExpiresAt = clock.Unix() + 1
	prime(0, time.Unix(id.ExpiresAt, 0).UTC().Add(-50*time.Millisecond))
	idleRequest(t, h, repo, "POST", lookup, key, 429)
	id.ExpiresAt = clock.Add(time.Hour).Unix()
	prime(0, clock)
	h.pause = func(_ context.Context, delay time.Duration) error {
		clock = clock.Add(2 * time.Hour)
		return nil
	}
	veto["signature"] = "s-" + idleHash(4)
	idleRequest(t, h, repo, "POST", vetoRoute, veto, 401)
	id.ExpiresAt = clock.Add(time.Hour).Unix()
	prime(0, clock)
	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	h.pause = func(_ context.Context, delay time.Duration) error {
		cancel()
		return requestCtx.Err()
	}
	r := httptest.NewRequestWithContext(requestCtx, "POST", vetoRoute, strings.NewReader(`{"key":"queued","signature":"`+veto["signature"]+`"}`))
	r.Header.Set("Authorization", "Bearer "+repo+":11")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || h.waiters != 0 {
		t.Fatalf("canceled request: %d, %d waiters", w.Code, h.waiters)
	}
	checkEmpty(clock.Add(100 * time.Millisecond))
	if _, err := store.key(repo, "queued").Collection("passes").Doc(veto["signature"]).Get(ctx); !notFound(err) {
		t.Fatalf("expired or canceled request wrote a veto: %v", err)
	}

	// A saturated instance must not allocate another ordinary wait slot.
	// Leave room for a veto and keep skip notices independent.
	h.waiters = ordinarySlots
	idleRequest(t, h, repo, "POST", lookup, key, 429)
	batch := map[string]any{"entries": []candidateQuery{{Key: "queued"}, {Key: "other"}}}
	idleRequest(t, h, repo, "POST", "/v1/passes:batchCandidates", batch, 429)
	if w := idleRequest(t, h, repo, "POST", vetoRoute, key, 429); w.Body.Len() != 0 {
		t.Fatal("invalid veto was marked as retryable")
	}
	idleRequest(t, h, repo, "POST", vetoRoute, map[string]string{"unknown": "bad"}, 429)
	checkEmpty(clock.Add(100 * time.Millisecond))
	idleRequest(t, h, repo, "POST", "/v1/passes:use", nil, 400)
	h.pause = func(_ context.Context, delay time.Duration) error {
		if h.waiters != ordinarySlots+1 || delay != 200*time.Millisecond {
			t.Fatalf("veto behind ordinary waiters: %d %v", h.waiters, delay)
		}
		clock = clock.Add(delay)
		return nil
	}
	idleRequest(t, h, repo, "POST", vetoRoute, veto, 204)
	if h.waiters != ordinarySlots {
		t.Fatalf("leaked wait slot after veto: %d", h.waiters)
	}
	prime(1, clock)
	idleRequest(t, h, repo, "POST", vetoRoute, key, 400)
	checkEmpty(clock)
}
