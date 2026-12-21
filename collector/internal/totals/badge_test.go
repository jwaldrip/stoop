package totals

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

// wantBadge draws the badge for a net saving. nil is the badge of a project
// that has reported nothing.
func wantBadge(t *testing.T, net *int64) []byte {
	t.Helper()
	svg, err := badge.SVG("ci", net)
	if err != nil {
		t.Fatal(err)
	}
	return svg
}

// oldBadgeSVG draws a project's badge the way the service did before Sums: it
// reads the CI and the Developer aggregates of the last 30 UTC days, sums them
// through accumulator and takes the net from the window. It stays here so that
// the one-read badge is held to the output of the two-read one.
func oldBadgeSVG(ctx context.Context, db store.Store, id string, now time.Time) ([]byte, error) {
	exists, err := db.HasProject(ctx, id)
	if err != nil {
		return nil, err
	}
	var net *int64
	if exists {
		today := midnight(now)
		var ci, dev accumulator
		for _, part := range []struct {
			source store.Source
			target *accumulator
		}{{store.CI, &ci}, {store.Developer, &dev}} {
			agg, err := db.Aggregate(ctx, store.Filter{PKey: id, Source: part.source, Days: days(today, 30)})
			if err != nil {
				return nil, err
			}
			if err := part.target.add(agg); err != nil {
				return nil, err
			}
		}
		window := ci.window(date(today.AddDate(0, 0, -29)), date(today), nil, &dev)
		if window.Jobs > 0 {
			value := window.NetSavedMS
			net = &value
		}
	}
	return badge.SVG("ci", net)
}

type badgeCase struct {
	name   string
	handle string
	net    *int64 // what the badge must show; nil is "no reports yet"
}

// badgeFixture holds jobs for a handful of projects, one for each way the
// one-read badge could drift from the two-read one. Jobs lie in or just
// outside the 30 UTC days that end on now's day.
func badgeFixture(now time.Time) ([]store.Job, []string, []badgeCase) {
	today := midnight(now)
	window := days(today, 30)
	before, after := date(today.AddDate(0, 0, -30)), date(today.AddDate(0, 0, 1))
	var jobs []store.Job
	add := func(handle string, source store.Source, day string, c schema.Counters) {
		jobs = append(jobs, store.Job{ID: fmt.Sprintf("%s-%d", handle, len(jobs)), PKey: handle, Source: source, Day: day, Established: true, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, store.JobTTLDays), Counters: c})
	}
	ci := func(handle, day string, saved, overhead int64) {
		add(handle, store.CI, day, schema.Counters{Checks: 1, Skipped: 1, SavedMS: saved, OverheadMS: overhead, LargestSavedMS: saved})
	}

	// "none" has a project and no jobs. "dev-only" has only Developer jobs.
	add("dev-only", store.Developer, window[3], schema.Counters{Checks: 4, Skipped: 3, SavedMS: 3_600_000, LargestSavedMS: 3_600_000})
	add("dev-only", store.Developer, window[20], schema.Counters{Checks: 4, Skipped: 3, SavedMS: 1_800_000, LargestSavedMS: 1_800_000})

	// More spent than saved: a reporting project shows "no net saving", not
	// "no reports yet".
	ci("negative", window[2], 10_000, 25_000)
	ci("negative", window[20], 0, 5_000)

	// The first and last day of the window, and the days either side of the
	// 15-day chunk boundary of a store that reads 15 days at a time. The jobs
	// outside the window, a Developer job and another project's job must not
	// count.
	ci("boundary", window[0], 60_000, 1_000)
	ci("boundary", window[14], 120_000, 2_000)
	ci("boundary", window[15], 180_000, 3_000)
	ci("boundary", window[29], 240_000, 4_000)
	ci("boundary", before, 9_000_000_000, 1)
	ci("boundary", after, 9_000_000_000, 1)
	add("boundary", store.Developer, window[14], schema.Counters{Checks: 1, Skipped: 1, SavedMS: 8_000_000_000, LargestSavedMS: 8_000_000_000})
	ci("neighbour", window[15], 7_000_000_000, 0)

	// Sums past the largest safe integer. The first project's net passes it and
	// is clamped. The second's saved time passes it while its net does not, so
	// the net must come from the sums before they are clamped.
	ci("near-max", window[1], maxSafe-7, 3)
	ci("near-max", window[16], 100, 0)
	ci("clamp-order", window[5], maxSafe, maxSafe-30_000)
	ci("clamp-order", window[25], 100_000, 20_000)

	projects := []string{"none", "dev-only", "negative", "boundary", "neighbour", "near-max", "clamp-order"}
	cases := []badgeCase{
		{"no jobs", "none", nil},
		{"developer jobs only", "dev-only", nil},
		{"negative net", "negative", new(int64(-20_000))},
		{"span across the chunk boundary", "boundary", new(int64(590_000))},
		{"net past the safe integer", "near-max", new(maxSafe)},
		{"net from sums that are still unclamped", "clamp-order", new(int64(110_000))},
		{"unknown handle", "unknown", nil},
	}
	return jobs, projects, cases
}

func TestBadgeIsByteIdenticalToTheTwoReadBadge(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	jobs, projects, cases := badgeFixture(now)
	inMemory := memory.New()
	if err := inMemory.Update(ctx, func(tx store.Tx) error {
		for _, j := range jobs {
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		for _, id := range projects {
			if err := tx.PutProject(store.Project{ID: id}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	inFirestore, _ := startFakeFirestore(t, rowsOf(jobs), projects...)
	for _, backend := range []struct {
		name string
		db   store.Store
	}{{"memory", inMemory}, {"firestore", inFirestore}} {
		t.Run(backend.name, func(t *testing.T) {
			service := New(backend.db, func() time.Time { return now }, nil)
			for _, c := range cases {
				old, err := oldBadgeSVG(ctx, backend.db, c.handle, now)
				if err != nil {
					t.Fatalf("%s: two-read badge: %v", c.name, err)
				}
				got, err := service.Badge(ctx, c.handle, true, func() bool { return true })
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				if !bytes.Equal(got.SVG, old) {
					t.Fatalf("%s: one-read badge differs from the two-read badge\none:\n%s\ntwo:\n%s", c.name, got.SVG, old)
				}
				if want := wantBadge(t, c.net); !bytes.Equal(got.SVG, want) {
					t.Fatalf("%s: badge is not the expected one\ngot:\n%s\nwant:\n%s", c.name, got.SVG, want)
				}
			}
		})
	}
}

func TestBadgeNetIsTakenFromUnclampedSums(t *testing.T) {
	const asOf = 253_402_300_799
	for _, tc := range []struct {
		name string
		sums store.Sums
		net  *int64
	}{
		{"no jobs", store.Sums{}, nil},
		{"no jobs hide stray sums", store.Sums{SavedMS: 5, OverheadMS: 9}, nil},
		{"net saving", store.Sums{Jobs: 3, SavedMS: 500_000, OverheadMS: 20_000}, new(int64(480_000))},
		{"negative net", store.Sums{Jobs: 1, SavedMS: 10, OverheadMS: 30}, new(int64(-20))},
		{"zero net", store.Sums{Jobs: 1, SavedMS: 7, OverheadMS: 7}, new(int64(0))},
		{"saved time clamps", store.Sums{Jobs: 1, SavedMS: math.MaxInt64}, new(maxSafe)},
		{"overhead clamps", store.Sums{Jobs: 1, OverheadMS: math.MaxInt64}, new(-maxSafe)},
		{"both past the limit", store.Sums{Jobs: 1, SavedMS: maxSafe + 100, OverheadMS: maxSafe + 40}, new(int64(60))},
		{"largest exact count", store.Sums{Jobs: maxSafe, SavedMS: 100}, new(int64(100))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderBadge(tc.sums, asOf)
			if err != nil {
				t.Fatal(err)
			}
			var snapshot BadgeSnapshot
			if tc.net != nil {
				snapshot = BadgeSnapshot{AsOf: asOf, Jobs: tc.sums.Jobs, NetSavedMS: *tc.net}
			}
			if got.Snapshot != snapshot {
				t.Fatalf("snapshot=%+v, want %+v", got.Snapshot, snapshot)
			}
			if want := wantBadge(t, tc.net); !bytes.Equal(got.SVG, want) {
				t.Fatalf("got:\n%s\nwant:\n%s", got.SVG, want)
			}
		})
	}
	for _, bad := range []store.Sums{{Jobs: -1}, {Jobs: 1, SavedMS: -1}, {Jobs: 1, OverheadMS: -1}} {
		if _, err := renderBadge(bad, asOf); !errors.Is(err, store.ErrBadDoc) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	for _, tc := range []struct{ jobs, when int64 }{{1, 0}, {1, asOf + 1}, {maxSafe + 1, asOf}} {
		got, err := renderBadge(store.Sums{Jobs: tc.jobs, SavedMS: 60_000}, tc.when)
		if err != nil || got.Snapshot != (BadgeSnapshot{}) || !bytes.Equal(got.SVG, wantBadge(t, new(int64(60_000)))) {
			t.Fatalf("out-of-range snapshot input %+v: snapshot=%+v err=%v", tc, got.Snapshot, err)
		}
	}
}

func TestFirestoreSumsKeepsErrorClasses(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	db, fake := startFakeFirestore(t, nil, "project")
	filter := store.Filter{PKey: "project", Source: store.CI, Days: days(midnight(now), 30)}
	for _, tc := range []struct {
		name   string
		inject error
		want   error
	}{
		{"unavailable", status.Error(codes.Unavailable, "injected"), store.ErrUnavailable},
		{"deadline", status.Error(codes.DeadlineExceeded, "injected"), store.ErrUnavailable},
		{"internal", status.Error(codes.Internal, "injected"), store.ErrUnavailable},
		{"missing index", status.Error(codes.FailedPrecondition, "injected"), store.ErrIndexMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake.failAggregations(tc.inject)
			defer fake.failAggregations(nil)
			if _, err := db.Sums(ctx, filter); !errors.Is(err, tc.want) {
				t.Fatalf("Sums: %v, want %v", err, tc.want)
			}
			// A failed read is cached for a minute, so each case needs its own service.
			service := New(db, func() time.Time { return now }, nil)
			if got, err := service.Badge(ctx, "project", true, func() bool { return true }); !errors.Is(err, tc.want) || len(got.SVG) != 0 || got.Snapshot != (BadgeSnapshot{}) {
				t.Fatalf("Badge: %v with %d bytes, want %v and no badge", err, len(got.SVG), tc.want)
			}
		})
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := db.Sums(canceled, filter); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("canceled context: %v", err)
	}
}

// A filter with no project selects every project's jobs. The store must refuse
// it before it reads anything.
func TestFirestoreSumsRefusesAFilterWithNoProject(t *testing.T) {
	db, fake := startFakeFirestore(t, nil)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	if _, err := db.Sums(context.Background(), store.Filter{Source: store.CI, Days: days(midnight(now), 30)}); !errors.Is(err, store.ErrBadDoc) {
		t.Fatalf("Sums: %v", err)
	}
	if got := fake.take(); got.lookups+got.queries+got.commits+len(got.begins)+len(got.aggs) != 0 {
		t.Fatalf("the store reached the server: %+v", got)
	}
}
