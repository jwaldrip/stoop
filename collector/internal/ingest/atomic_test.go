package ingest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

func TestReverseCommitKeepsLatestMarkersAndEarliestLaunch(t *testing.T) {
	ctx := context.Background()
	later := time.Date(2026, 12, 2, 0, 0, 1, 0, time.UTC)
	clock := &fakeClock{later}
	db := memory.New()
	key := make([]byte, 32)
	s := New(db, key, clock)
	newReport := report(101, schema.GitHubActions)
	accept(t, s, newReport, true)
	clock.now = later.Add(-2 * time.Second)
	oldReport := report(102, schema.GitHubActions)
	accept(t, s, oldReport, true)
	id, err := identity.PKey(key, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(ctx, func(tx store.Tx) error {
		p, ok, err := tx.Project(id)
		if err != nil {
			return err
		}
		if !ok || p.LastDay != "2026-12-02" || p.PrevDay != "2026-12-01" || !p.ExpireAt.Equal(time.Date(2027, 1, 6, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("markers=%+v", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ci, _, err := db.Launch(ctx)
	if err != nil || ci != "2026-12-01" {
		t.Fatalf("launch=%s err=%v", ci, err)
	}
	if get(t, db, oldReport.Report).Established {
		t.Fatal("future report established an earlier one")
	}
}

type (
	failLaunchStore struct{ store.Store }
	failLaunchTx    struct{ store.Tx }
)

func (failLaunchTx) PutLaunch(string, string) error { return errors.New("injected launch failure") }
func (s failLaunchStore) Update(ctx context.Context, fn func(store.Tx) error) error {
	return s.Store.Update(ctx, func(tx store.Tx) error { return fn(failLaunchTx{tx}) })
}

func TestLaunchFailureRollsBackJobAndProject(t *testing.T) {
	db := memory.New()
	clock := &fakeClock{time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	s := New(failLaunchStore{db}, make([]byte, 32), clock)
	r := report(123, schema.GitHubActions)
	if changed, err := s.Accept(context.Background(), r, r.Project); err == nil || changed {
		t.Fatal("launch failure accepted")
	}
	err := db.Update(context.Background(), func(tx store.Tx) error {
		_, ok, err := tx.Job(r.Report)
		if ok {
			t.Fatal("job committed without launch")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ci, dev, err := db.Launch(context.Background())
	if err != nil || ci != "" || dev != "" {
		t.Fatal("launch mutated")
	}
}
