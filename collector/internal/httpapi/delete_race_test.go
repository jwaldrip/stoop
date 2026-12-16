package httpapi

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	firestorestore "github.com/jwaldrip/stoop/collector/internal/store/firestore"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestDeleteRetainsMarkerForConcurrentIngest(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator unavailable")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must use loopback")
	}
	batchDone, resume := make(chan struct{}), make(chan struct{})
	var once, release sync.Once
	unblock := func() { release.Do(func() { close(resume) }) }
	defer unblock()
	interceptor := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		err := invoke(ctx, method, req, reply, cc, opts...)
		if err != nil || !strings.HasSuffix(method, "/Commit") {
			return err
		}
		commit, ok := req.(*firestorepb.CommitRequest)
		if !ok || len(commit.Transaction) != 0 {
			return err
		}
		for _, w := range commit.Writes {
			if strings.Contains(w.GetDelete(), "/documents/jobs/") {
				once.Do(func() {
					close(batchDone)
					select {
					case <-resume:
					case <-ctx.Done():
					}
				})
				break
			}
		}
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(host, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithUnaryInterceptor(interceptor))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-delete-race-%d", time.Now().UnixNano()), option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := firestorestore.NewForEmulator(client)
	key := make([]byte, 32)
	project, _ := identity.RepositoryProject("Example/Repo")
	pkey, _ := identity.PKey(key, project)
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	err = db.Update(ctx, func(tx store.Tx) error {
		if err := tx.PutJob(store.Job{ID: strings.Repeat("1", 32), PKey: pkey, Source: store.CI, Day: today, Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: pkey, LastDay: today, ExpireAt: now.AddDate(0, 0, 35)})
	})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		n        int64
		complete bool
		err      error
	}
	done := make(chan result, 1)
	go func() { n, complete, err := db.DeleteProject(ctx, pkey, 10); done <- result{n, complete, err} }()
	select {
	case <-batchDone:
	case got := <-done:
		t.Fatalf("delete returned before batch barrier: %+v", got)
	case <-ctx.Done():
		t.Fatal("delete batch did not complete")
	}
	report := schema.Report{V: 1, Source: schema.GitHubActions, Report: strings.Repeat("2", 32), Seq: 1, Project: project, Counters: schema.Counters{Checks: 1}}
	accepted, err := ingest.New(db, key, nil).Accept(ctx, report, project, "1")
	if err != nil || !accepted {
		t.Fatalf("concurrent report accepted=%v err=%v", accepted, err)
	}
	unblock()
	select {
	case got := <-done:
		if got.err != nil || got.n != 1 || got.complete {
			t.Fatalf("delete=%+v", got)
		}
	case <-ctx.Done():
		t.Fatal("delete did not return")
	}
	err = db.Update(ctx, func(tx store.Tx) error {
		_, job, err := tx.Job(report.Report)
		if err != nil {
			return err
		}
		if !job {
			return fmt.Errorf("new report missing")
		}
		_, marker, err := tx.Project(pkey)
		if err != nil {
			return err
		}
		if !marker {
			return fmt.Errorf("project marker missing")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
