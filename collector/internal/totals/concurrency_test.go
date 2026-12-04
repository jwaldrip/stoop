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

func (s *observedStore) HasProject(context.Context, string) (bool, error) {
	panic("badge must not reveal project presence")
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
func TestWarmHitsAndOtherKeysDoNotWaitOnSlowMiss(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 16), release: make(chan struct{})}
	s := New(backend, nil)
	ctx := context.Background()
	allow := func() bool { return true }
	if _, err := s.Badge(ctx, "warm", true, allow); err != nil {
		t.Fatal(err)
	}
	slow := make(chan error, 1)
	go func() { _, err := s.Badge(ctx, "slow", true, allow); slow <- err }()
	<-backend.started
	follower := make(chan error, 1)
	go func() { _, err := s.Badge(ctx, "slow", true, allow); follower <- err }()
	other := make(chan error, 2)
	go func() { _, err := s.Badge(ctx, "warm", true, allow); other <- err }()
	go func() { _, err := s.Badge(ctx, "other", true, allow); other <- err }()
	for range 2 {
		select {
		case err := <-other:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("unrelated request stalled")
		}
	}
	select {
	case <-backend.started:
		t.Fatal("same-key miss was not coalesced")
	case <-time.After(50 * time.Millisecond):
	}
	close(backend.release)
	if err := <-slow; err != nil {
		t.Fatal(err)
	}
	if err := <-follower; err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	calls := backend.calls["slow"]
	backend.mu.Unlock()
	if calls != 2 {
		t.Fatalf("aggregate calls=%d", calls)
	}
}
func TestBackendConcurrencyIsBounded(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 32), release: make(chan struct{}), blockAll: true}
	s := New(backend, nil)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Badge(context.Background(), string(rune('a'+i)), true, func() bool { return true })
			errs <- err
		}(i)
	}
	for range 3 {
		select {
		case <-backend.started:
		case <-time.After(time.Second):
			t.Fatal("backend did not start")
		}
	}
	select {
	case <-backend.started:
		t.Fatal("backend concurrency exceeded")
	case <-time.After(50 * time.Millisecond):
	}
	close(backend.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	backend.mu.Lock()
	peak := backend.peak
	backend.mu.Unlock()
	if peak > 3 {
		t.Fatalf("peak=%d", peak)
	}
}
func TestMissingAndEmptyBadgesUseSameLookup(t *testing.T) {
	base := memory.New()
	if err := base.Update(context.Background(), func(tx store.Tx) error { return tx.PutProject(store.Project{ID: "known"}) }); err != nil {
		t.Fatal(err)
	}
	backend := &observedStore{Store: base, calls: map[string]int{}, started: make(chan string, 2), release: make(chan struct{})}
	s := New(backend, func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) })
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
	if backend.calls["known"] != 2 || backend.calls["missing"] != 2 {
		t.Fatal("different lookup paths")
	}
}
func TestWaiterCancellationDoesNotBlockLeader(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 2), release: make(chan struct{})}
	s := New(backend, nil)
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
}

func (s *blockedLaunch) Launch(ctx context.Context) (string, string, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	close(s.started)
	select {
	case <-s.release:
		return s.Store.Launch(ctx)
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}
func TestCanceledTotalsLeaderDoesNotPoisonFollowers(t *testing.T) {
	backend := &blockedLaunch{Store: memory.New(), started: make(chan struct{}), release: make(chan struct{})}
	s := New(backend, nil)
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
		t.Fatalf("cache=%v", err)
	}
	backend.mu.Lock()
	calls := backend.calls
	backend.mu.Unlock()
	if calls != 1 {
		t.Fatalf("backend calls=%d", calls)
	}
}
func TestCanceledBadgeLeaderDoesNotPoisonFollowers(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 2), release: make(chan struct{})}
	s := New(backend, nil)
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

func TestAbandonedBadgesCannotStarveTotals(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 8), release: make(chan struct{}), blockAll: true}
	defer close(backend.release)
	s := New(backend, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 3)
	for i := range 3 {
		go func(i int) {
			_, err := s.Badge(ctx, string(rune('a'+i)), true, func() bool { return true })
			done <- err
		}(i)
	}
	for range 3 {
		<-backend.started
	}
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
	s := New(backend, nil)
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
	cached, err := s.Totals(context.Background(), false, allow)
	if err != nil || string(cached) != string(first.body) || permits.Load() != 1 {
		t.Fatalf("disabled cache after refresh: %v", err)
	}
}

func TestDisabledBadgeDoesNotJoinRefresh(t *testing.T) {
	backend := &observedStore{Store: memory.New(), calls: map[string]int{}, started: make(chan string, 2), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(backend.release) }) }
	defer unblock()
	s := New(backend, nil)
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
	cached, err := s.Badge(context.Background(), "slow", false, allow)
	backend.mu.Lock()
	calls = backend.calls["slow"]
	backend.mu.Unlock()
	if err != nil || string(cached.JSON) != string(first.badge.JSON) || string(cached.SVG) != string(first.badge.SVG) || calls != 2 || permits.Load() != 1 {
		t.Fatalf("disabled cache after refresh: err=%v calls=%d permits=%d", err, calls, permits.Load())
	}
}
