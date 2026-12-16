package totals

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type observedStore struct {
	store.Store
	mu           sync.Mutex
	calls        map[string]int
	started      chan string
	release      chan struct{}
	blockAll     bool
	active, peak int
}

func (s *observedStore) HasProject(_ context.Context, id string) (bool, error) {
	return id != "missing", nil
}

func (s *observedStore) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	if f.PKey == "" {
		return s.Store.Aggregate(ctx, f)
	}
	s.mu.Lock()
	s.calls[f.PKey]++
	s.active++
	if s.active > s.peak {
		s.peak = s.active
	}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.active--; s.mu.Unlock() }()
	if s.blockAll || f.PKey == "slow" {
		s.started <- f.PKey
		select {
		case <-s.release:
		case <-ctx.Done():
			return store.Agg{}, ctx.Err()
		}
	}
	return s.Store.Aggregate(ctx, f)
}

func TestConcurrentBadgeReadsUseBoundedWaves(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 16), release: make(chan struct{}), blockAll: true}
	s := New(backend, nil, nil)
	var permits atomic.Int64
	queued := make(chan struct{})
	allow := func() bool {
		if permits.Add(1) == 2 {
			close(queued)
		}
		return true
	}
	out := make(chan error, 2)
	go func() { _, err := s.Badge(context.Background(), "a", true, allow); out <- err }()
	<-backend.started
	go func() { _, err := s.Badge(context.Background(), "b", true, allow); out <- err }()
	<-queued
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Badge(ctx, "c", true, allow); !errors.Is(err, context.Canceled) {
		t.Fatalf("joined waiter=%v", err)
	}
	close(backend.release)
	for range 2 {
		if err := <-out; err != nil {
			t.Fatal(err)
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if permits.Load() != 2 || backend.peak > 2 || len(backend.calls) != 2 {
		t.Fatalf("permits=%d peak=%d calls=%v", permits.Load(), backend.peak, backend.calls)
	}
	for _, id := range []string{"a", "b"} {
		if backend.calls[id] != 2 {
			t.Fatalf("%s: calls=%d", id, backend.calls[id])
		}
	}
}

func TestMissingAndEmptyBadgesUseSameLookup(t *testing.T) {
	base := memory.New()
	if err := base.Update(context.Background(), func(tx store.Tx) error { return tx.PutProject(store.Project{ID: "known"}) }); err != nil {
		t.Fatal(err)
	}
	backend := &observedStore{Store: base, calls: map[string]int{}, started: make(chan string, 2), release: make(chan struct{})}
	s := New(backend, func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }, nil)
	a, err := s.Badge(context.Background(), "known", true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Badge(context.Background(), "missing", true, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if string(a.SVG) != string(b.SVG) || string(a.JSON) != string(b.JSON) {
		t.Fatal("empty results differ")
	}
	if backend.calls["known"] != 2 || backend.calls["missing"] != 0 {
		t.Fatalf("unexpected backend calls: %v", backend.calls)
	}
}

func TestWaiterCancellationDoesNotBlockLeader(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 8), release: make(chan struct{})}
	s := New(backend, nil, nil)
	done := make(chan error, 1)
	go func() {
		_, err := s.Badge(context.Background(), "slow", true, func() bool { return true })
		done <- err
	}()
	<-backend.started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Badge(ctx, "slow", true, func() bool { return true }); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter=%v", err)
	}
	close(backend.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type blockedLaunch struct {
	store.Store
	started chan struct{}
	release chan struct{}
	calls   int
	mu      sync.Mutex
	once    sync.Once
}

func (s *blockedLaunch) Launch(ctx context.Context) (string, string, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	s.once.Do(func() { close(s.started) })
	select {
	case <-s.release:
		return s.Store.Launch(ctx)
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

func TestCanceledTotalsLeaderDoesNotPoisonFollowers(t *testing.T) {
	backend := &blockedLaunch{Store: memory.New(), started: make(chan struct{}), release: make(chan struct{})}
	s := New(backend, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := s.Totals(ctx, true, func() bool { return true }); first <- err }()
	<-backend.started
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader=%v", err)
	}
	next := make(chan error, 1)
	go func() { _, err := s.Totals(context.Background(), true, func() bool { return true }); next <- err }()
	close(backend.release)
	if err := <-next; err != nil {
		t.Fatalf("follower=%v", err)
	}
	if _, err := s.Totals(context.Background(), true, func() bool { return true }); err != nil {
		t.Fatalf("subsequent read=%v", err)
	}
	backend.mu.Lock()
	calls := backend.calls
	backend.mu.Unlock()
	if calls != 3 {
		t.Fatalf("backend calls=%d", calls)
	}
}

func TestCanceledBadgeLeaderDoesNotPoisonFollowers(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 8), release: make(chan struct{})}
	s := New(backend, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := s.Badge(ctx, "slow", true, func() bool { return true }); first <- err }()
	<-backend.started
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader=%v", err)
	}
	next := make(chan error, 1)
	go func() {
		_, err := s.Badge(context.Background(), "slow", true, func() bool { return true })
		next <- err
	}()
	close(backend.release)
	if err := <-next; err != nil {
		t.Fatalf("follower=%v", err)
	}
	backend.mu.Lock()
	calls := backend.calls["slow"]
	backend.mu.Unlock()
	if calls != 2 {
		t.Fatalf("aggregate calls=%d", calls)
	}
}

func TestBadgeAndTotalsShareGate(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 8), release: make(chan struct{}), blockAll: true}
	s := New(backend, nil, nil)
	done := make(chan error, 4)
	for _, id := range []string{"a", "b", "c", "d"} {
		go func(id string) {
			_, err := s.Badge(context.Background(), id, true, func() bool { return true })
			done <- err
		}(id)
	}
	for range 4 {
		<-backend.started
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.Totals(ctx, true, func() bool { return true }); !errors.Is(err, context.DeadlineExceeded) {
		close(backend.release)
		t.Fatalf("totals bypassed occupied gate: %v", err)
	}
	close(backend.release)
	for range 4 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestAbandonedBadgesCannotStarveTotals(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 8), release: make(chan struct{}), blockAll: true}
	defer close(backend.release)
	s := New(backend, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 3)
	for i := range 3 {
		go func(i int) {
			_, err := s.Badge(ctx, string(rune('a'+i)), true, func() bool { return true })
			done <- err
		}(i)
	}
	<-backend.started
	cancel()
	for range 3 {
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("badge cancellation=%v", err)
		}
	}
	totalCtx, totalCancel := context.WithTimeout(context.Background(), time.Second)
	defer totalCancel()
	if _, err := s.Totals(totalCtx, true, func() bool { return true }); err != nil {
		t.Fatalf("totals starved: %v", err)
	}
}

func TestDisabledTotalsDoesNotJoinRefresh(t *testing.T) {
	backend := &blockedLaunch{Store: memory.New(), started: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(backend.release) }) }
	defer unblock()
	s := New(backend, nil, nil)
	var permits atomic.Int64
	allow := func() bool { permits.Add(1); return true }
	type result struct {
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		body, err := s.Totals(context.Background(), true, allow)
		done <- result{body, err}
	}()
	select {
	case <-backend.started:
	case <-time.After(time.Second):
		t.Fatal("totals refresh did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := s.Totals(ctx, false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled in-flight totals: %v", err)
	}
	backend.mu.Lock()
	calls := backend.calls
	backend.mu.Unlock()
	if calls != 1 || permits.Load() != 1 {
		t.Fatalf("disabled follower reached backend or limiter: calls=%d permits=%d", calls, permits.Load())
	}
	unblock()
	first := <-done
	if first.err != nil {
		t.Fatal(first.err)
	}
	if _, err := s.Totals(context.Background(), false, allow); !errors.Is(err, ErrDisabled) || permits.Load() != 1 {
		t.Fatalf("disabled after refresh: %v", err)
	}
}

func TestDisabledBadgeDoesNotJoinRefresh(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 2), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(backend.release) }) }
	defer unblock()
	s := New(backend, nil, nil)
	var permits atomic.Int64
	allow := func() bool { permits.Add(1); return true }
	type result struct {
		badge Badge
		err   error
	}
	done := make(chan result, 1)
	go func() {
		badge, err := s.Badge(context.Background(), "slow", true, allow)
		done <- result{badge, err}
	}()
	select {
	case <-backend.started:
	case <-time.After(time.Second):
		t.Fatal("badge refresh did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := s.Badge(ctx, "slow", false, allow); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled in-flight badge: %v", err)
	}
	backend.mu.Lock()
	calls := backend.calls["slow"]
	backend.mu.Unlock()
	if calls != 1 || permits.Load() != 1 {
		t.Fatalf("disabled follower reached backend or limiter: calls=%d permits=%d", calls, permits.Load())
	}
	unblock()
	first := <-done
	if first.err != nil {
		t.Fatal(first.err)
	}
	_, err := s.Badge(context.Background(), "slow", false, allow)
	backend.mu.Lock()
	calls = backend.calls["slow"]
	backend.mu.Unlock()
	if !errors.Is(err, ErrDisabled) || calls != 2 || permits.Load() != 1 {
		t.Fatalf("disabled after refresh: err=%v calls=%d permits=%d", err, calls, permits.Load())
	}
}
