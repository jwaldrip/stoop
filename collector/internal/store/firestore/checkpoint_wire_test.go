package firestorestore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/storetest"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func emulatorAddress(t *testing.T) string {
	t.Helper()
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	return host
}

func wireClient(t *testing.T, opts ...grpc.DialOption) *firestore.Client {
	t.Helper()
	host := emulatorAddress(t)
	opts = append([]grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}, opts...)
	conn, err := grpc.NewClient(host, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	client, err := firestore.NewClient(context.Background(), fmt.Sprintf("stoop-wire-%d", time.Now().UnixNano()), option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestFoldRetriesAndAmbiguousCommit(t *testing.T) {
	for _, mode := range []string{"abort", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			var armed, landed atomic.Bool
			interceptor := func(ctx context.Context, method string, req, reply interface{}, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
				if strings.HasSuffix(method, "/Commit") && armed.Load() {
					if mode == "abort" && armed.CompareAndSwap(true, false) {
						return status.Error(codes.Aborted, "injected")
					}
					if mode == "ambiguous" {
						if landed.CompareAndSwap(false, true) {
							if err := invoke(ctx, method, req, reply, cc, opts...); err != nil {
								return err
							}
						}
						return status.Error(codes.Unavailable, "injected")
					}
				}
				return invoke(ctx, method, req, reply, cc, opts...)
			}
			client := wireClient(t, grpc.WithUnaryInterceptor(interceptor))
			db := NewForEmulator(client)
			ctx := context.Background()
			if _, err := store.Init(ctx, db, "2026-11-30"); err != nil {
				t.Fatal(err)
			}
			day := store.Day{Date: "2026-12-01", CI: store.Agg{Jobs: 1, JobsSkipping: 1, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 10, LargestSavedMS: 10}}}
			armed.Store(true)
			attemptCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, err := store.Fold(attemptCtx, db, day)
			cancel()
			armed.Store(false)
			if mode == "abort" && err != nil {
				t.Fatal(err)
			}
			if mode == "ambiguous" && !errors.Is(err, store.ErrUnavailable) {
				t.Fatalf("ambiguous=%v", err)
			}
			cp, err := store.Fold(ctx, db, day)
			if !errors.Is(err, store.ErrExists) || cp.Folded != 1 || cp.CI.Jobs != 1 {
				t.Fatalf("retry=%+v err=%v", cp, err)
			}
		})
	}
}

type transactionIDs struct {
	mu     sync.Mutex
	values [][]byte
	before func(context.Context, int) error
}
type observingStream struct {
	grpc.ClientStream
	ids *transactionIDs
}

func (s observingStream) SendMsg(message interface{}) error {
	var id []byte
	switch m := message.(type) {
	case *firestorepb.RunAggregationQueryRequest:
		id = m.GetTransaction()
	case *firestorepb.RunQueryRequest:
		id = m.GetTransaction()
	}
	if id != nil {
		s.ids.mu.Lock()
		s.ids.values = append(s.ids.values, append([]byte(nil), id...))
		n := len(s.ids.values)
		s.ids.mu.Unlock()
		if s.ids.before != nil {
			if err := s.ids.before(s.Context(), n); err != nil {
				return err
			}
		}
	}
	return s.ClientStream.SendMsg(message)
}

func TestAggregateUsesOneSnapshot(t *testing.T) {
	var ids transactionIDs
	interceptor := func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		stream, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			return nil, err
		}
		return observingStream{ClientStream: stream, ids: &ids}, nil
	}
	client := wireClient(t, grpc.WithStreamInterceptor(interceptor))
	db := NewForEmulator(client)
	days := make([]string, 30)
	base := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for i := range days {
		days[i] = base.AddDate(0, 0, i-29).Format("2006-01-02")
	}
	if _, err := db.Aggregate(context.Background(), store.Filter{PKey: "project", Source: store.CI, Days: days}); err != nil {
		t.Fatal(err)
	}
	ids.mu.Lock()
	defer ids.mu.Unlock()
	if len(ids.values) != 10 {
		t.Fatalf("query count=%d", len(ids.values))
	}
	for _, id := range ids.values {
		if len(id) == 0 || !bytes.Equal(id, ids.values[0]) {
			t.Fatal("queries used different transactions")
		}
	}
}

// A serial scan cannot pass this barrier. Check the snapshot and the
// number of requests, not how quickly the emulator happens to respond.
func overlappingStore(t *testing.T, want int, fail bool) *Store {
	t.Helper()
	ready := make(chan struct{})
	ids := transactionIDs{before: func(ctx context.Context, n int) error {
		if n == want {
			close(ready)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ready:
			if fail && n == 1 {
				return status.Error(codes.FailedPrecondition, "index unavailable")
			}
			return nil
		}
	}}
	client := wireClient(t, grpc.WithStreamInterceptor(func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		stream, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			return nil, err
		}
		return observingStream{ClientStream: stream, ids: &ids}, nil
	}))
	t.Cleanup(func() {
		ids.mu.Lock()
		defer ids.mu.Unlock()
		if len(ids.values) != want {
			t.Fatalf("got %d simultaneous reads, want %d", len(ids.values), want)
		}
		for _, id := range ids.values {
			if len(id) == 0 || !bytes.Equal(id, ids.values[0]) {
				t.Fatal("reads used different transactions")
			}
		}
	})
	return NewForEmulator(client)
}

func TestBadgeSumsReadsOverlap(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			db := overlappingStore(t, 4, fail)
			at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			days := make([]string, 30)
			for i := range days {
				days[i] = at.AddDate(0, 0, i).Format("2006-01-02")
			}
			if err := db.Update(context.Background(), func(tx store.Tx) error {
				for i, day := range days {
					n := int64(i + 1)
					job := store.Job{
						ID: day, PKey: "p", Source: store.CI, Day: day, Established: true, Seq: 1, AcceptedAt: at, ExpireAt: at.AddDate(0, 0, 35),
						Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: n, LargestSavedMS: n, OverheadMS: 1},
					}
					if err := tx.PutJob(job); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got, err := db.Sums(ctx, store.Filter{PKey: "p", Source: store.CI, Days: days})
			if fail {
				if !errors.Is(err, store.ErrIndexMissing) || got != (store.Sums{}) {
					t.Fatalf("missing index returned %+v, %v", got, err)
				}
				return
			}
			if err != nil || got != (store.Sums{Jobs: 30, SavedMS: 465, OverheadMS: 30}) {
				t.Fatalf("badge totals: got %+v, %v", got, err)
			}
		})
	}
}

func TestGlobalAggregateReadsOverlap(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			db := overlappingStore(t, 7, fail)
			now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
			counters := schema.Counters{Checks: 1, Skipped: 1, SavedMS: 10, LargestSavedMS: 10, OverheadMS: 2}
			timed := store.Timed{Jobs: 1, Checks: 1, SavedMS: 10, OverheadMS: 2, BaselineMS: 20}
			job := store.Job{ID: "timed", PKey: "p", Source: store.CI, Day: "2026-12-02", Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: counters, Timed: &timed}
			if err := db.Update(context.Background(), func(tx store.Tx) error { return tx.PutJob(job) }); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got, err := db.Aggregate(ctx, store.Filter{Source: store.CI, Days: []string{job.Day}})
			if fail {
				if !errors.Is(err, store.ErrIndexMissing) || got != (store.Agg{}) {
					t.Fatalf("missing index returned %+v, %v", got, err)
				}
				return
			}
			want := store.Agg{Jobs: 1, JobsSkipping: 1, Counters: counters, Timed: timed}
			if err != nil || got != want {
				t.Fatalf("global totals: got %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

func TestFailedScanStopsAndJoinsOtherReads(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	started := make(chan struct{})
	var joined atomic.Bool
	err := readTogether(ctx, func(context.Context) error {
		<-started
		return store.ErrIndexMissing
	}, func(scan context.Context) error {
		close(started)
		<-scan.Done()
		joined.Store(errors.Is(context.Cause(scan), store.ErrIndexMissing))
		return scan.Err()
	})
	if !errors.Is(err, store.ErrIndexMissing) || !joined.Load() || ctx.Err() != nil {
		t.Fatalf("scan error=%v joined=%v transaction=%v", err, joined.Load(), ctx.Err())
	}
}

func TestReadTogetherContainsWorkerPanic(t *testing.T) {
	if err := readTogether(context.Background(), func(context.Context) error { panic("read failed") }); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("panic returned %v", err)
	}
}

func TestIndependentStoresFoldSameDayOnce(t *testing.T) {
	client := wireClient(t)
	first, second := NewForEmulator(client), NewForEmulator(client)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := store.Init(ctx, first, "2026-11-30"); err != nil {
		t.Fatal(err)
	}
	day := store.Day{Date: "2026-12-01", CI: store.Agg{Jobs: 1, JobsSkipping: 1, Counters: schema.Counters{Checks: 1, Skipped: 1, SavedMS: 10, LargestSavedMS: 10}}}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, db := range []*Store{first, second} {
		go func(db *Store) { <-start; _, err := store.Fold(ctx, db, day); results <- err }(db)
	}
	close(start)
	wins, duplicates := 0, 0
	for range 2 {
		err := <-results
		if err == nil {
			wins++
		} else if errors.Is(err, store.ErrExists) {
			duplicates++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || duplicates != 1 {
		t.Fatalf("wins=%d duplicates=%d", wins, duplicates)
	}
	cp, ok, err := first.Checkpoint(ctx)
	if err != nil || !ok || cp.Folded != 1 || cp.CI.Jobs != 1 {
		t.Fatalf("checkpoint=%+v err=%v", cp, err)
	}
}

func TestProductionTransactionsDoNotShareEmulatorGate(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	interceptor := func(ctx context.Context, method string, req, reply interface{}, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if strings.HasSuffix(method, "/Commit") {
			if commit, ok := req.(*firestorepb.CommitRequest); ok {
				for _, write := range commit.Writes {
					if strings.HasSuffix(write.GetUpdate().GetName(), "/projects/slow") {
						once.Do(func() { close(started) })
						select {
						case <-release:
						case <-ctx.Done():
							return ctx.Err()
						}
					}
				}
			}
		}
		return invoke(ctx, method, req, reply, cc, opts...)
	}
	client := wireClient(t, grpc.WithUnaryInterceptor(interceptor))
	db := New(client)
	if db.gate != nil {
		t.Fatal("production transaction gate enabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- db.Update(ctx, func(tx store.Tx) error { return tx.PutProject(store.Project{ID: "slow", ExpireAt: time.Now()}) })
	}()
	<-started
	other := make(chan error, 1)
	go func() {
		other <- db.Update(ctx, func(tx store.Tx) error { return tx.PutProject(store.Project{ID: "fast", ExpireAt: time.Now()}) })
	}()
	select {
	case err := <-other:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("unrelated transaction waited on checkpoint gate")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryContract(t *testing.T) { storetest.Recovery(t, NewForEmulator(wireClient(t))) }

func TestEmulatorGateIsExplicit(t *testing.T) {
	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:8080")
	if New(nil).gate != nil {
		t.Fatal("ambient emulator variable enabled the gate")
	}
	if NewForEmulator(nil).gate == nil {
		t.Fatal("explicit emulator gate missing")
	}
}
