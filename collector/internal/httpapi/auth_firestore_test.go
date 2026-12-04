package httpapi

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	firestorestore "github.com/jwaldrip/stoop/collector/internal/store/firestore"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type staticVerifier struct{}

func (staticVerifier) Verify(context.Context, string) (oidc.Identity, error) {
	return oidc.Identity{Repository: "Example/Repo", RepositoryID: "1296269", OwnerID: "42"}, nil
}
func TestFirestoreDeleteOnlyRemovesVerifiedProject(t *testing.T) {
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
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-auth-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	db := firestorestore.NewForEmulator(client)
	key := make([]byte, 32)
	project, _ := identity.RepositoryIDProject("1296269")
	pkey, _ := identity.PKey(key, project)
	now := time.Now().UTC()
	err = db.Update(ctx, func(tx store.Tx) error {
		for i := range 3 {
			source := store.CI
			if i == 2 {
				source = store.Developer
			}
			j := store.Job{ID: fmt.Sprintf("%032x", i), PKey: pkey, Source: source, Day: "2026-12-01", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}
			if err := tx.PutJob(j); err != nil {
				return err
			}
		}
		other := store.Job{ID: "other", PKey: "other", Source: store.CI, Day: "2026-12-01", Seq: 1, AcceptedAt: now, ExpireAt: now.AddDate(0, 0, 35), Counters: schema.Counters{Checks: 1}}
		if err := tx.PutJob(other); err != nil {
			return err
		}
		return tx.PutProject(store.Project{ID: pkey, ExpireAt: now.AddDate(0, 0, 35)})
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{DeleteVerifier: staticVerifier{}, Store: db, Key: key, Limits: limits.New(nil), Logs: &logx.Counters{}, AuthRoutesAccepted: true}
	w := authRequest(h, "/v1/delete", "e30.e30.AA")
	if w.Code != 200 || w.Body.String() != `{"deleted_jobs":3,"complete":true}` {
		t.Fatalf("delete=%d %s", w.Code, w.Body.String())
	}
	err = db.Update(ctx, func(tx store.Tx) error {
		_, ok, err := tx.Job("other")
		if err != nil {
			return err
		}
		if !ok {
			return store.ErrBadDoc
		}
		return nil
	})
	if err != nil {
		t.Fatal("other project removed", err)
	}
}

func TestClaimOverLoopback(t *testing.T) {
	h := &Handler{ClaimVerifier: staticVerifier{}, Store: memory.New(), Key: make([]byte, 32), Limits: limits.New(nil), Logs: &logx.Counters{}, AuthRoutesAccepted: true}
	server := httptest.NewServer(h)
	defer server.Close()
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/claim", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer e30.e30.AA")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	project, _ := identity.RepositoryIDProject("1296269")
	pkey, _ := identity.PKey(make([]byte, 32), project)
	if err != nil || resp.StatusCode != 200 || string(body) != `{"badge":"`+pkey+`"}` {
		t.Fatalf("status=%d body=%s err=%v", resp.StatusCode, body, err)
	}
}
