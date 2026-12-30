package passes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// meteredTestDB is a datastore client that charges its work, as the service's does.
func meteredTestDB(t *testing.T) *firestore.Client {
	t.Helper()
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		t.Skip("Firestore emulator is required")
	}
	loopback(t, host, false)
	conn, err := grpc.NewClient(host, append(DatastoreMeter(), grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	db, err := firestore.NewClient(t.Context(), fmt.Sprintf("stoop-meter-%d", time.Now().UnixNano()), option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func written(t *testing.T, doc *firestore.DocumentRef) map[string]any {
	t.Helper()
	snapshot, err := doc.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot.Data()
}

func TestMeterLimits(t *testing.T) {
	db := meteredTestDB(t)
	now := time.Now().UTC()
	job := func(tenant string) ciauth.Identity {
		return ciauth.Identity{Provider: ciauth.GitHub, Issuer: "issuer", OwnerID: "7" + tenant, Tenant: tenant, RunID: "1", RunAttempt: 1, Trusted: true, ExpiresAt: now.Add(time.Hour).Unix()}
	}
	verifier := tenantVerifier{"100": job("100"), "101": job("101"), "102": job("102"), "42": job("42"), "200": job("200")}
	// Each request here is requestUnits of work: the fake index does none.
	meter := &Meter{Client: db, Open: Limits{DailyOperations: 40}, Pool: Limits{DailyOperations: 70}, Now: func() time.Time { return now }}
	h := &Handler{Enabled: true, Verifier: verifier, Index: &tenantIndex{}, Blobs: tenantBlobs{}, Open: true, Allowlist: map[string]*int64{"42": nil}, Meter: meter, Now: meter.Now}
	// A tenant with a plan has its own ceiling and none of the pool's.
	if _, err := db.Collection("tenants").Doc("200").Set(t.Context(), map[string]any{"plan": map[string]any{"daily_operations": 1000}}); err != nil {
		t.Fatal(err)
	}
	ask := func(tenant string) (int, string) {
		return jobRequest(h, tenant, "POST", "/v1/pathsets", `{"key":"sample"}`)
	}
	admitted := func(tenant string) (n int) {
		for ; n < 20; n++ {
			code, body := ask(tenant)
			if code == 200 {
				continue
			}
			if code != 429 || body != `{"refusal":"quota"}` {
				t.Fatalf("%s: %d %s", tenant, code, body)
			}
			break
		}
		return n
	}
	if got := admitted("100"); got != 7 {
		t.Fatalf("a tenant's ceiling admitted %d requests", got)
	}
	if got := admitted("101"); got != 5 {
		t.Fatalf("the shared ceiling admitted %d more requests", got)
	}
	for tenant, want := range map[string]int{"102": 0, "42": 20, "200": 20} {
		if got := admitted(tenant); got != want {
			t.Errorf("%s: admitted %d, want %d", tenant, got, want)
		}
	}
	// A contradiction still reaches its handler a tenth past a spent ceiling.
	if code, body := jobRequest(h, "100", "POST", "/v1/contradictions", `{}`); code != 400 {
		t.Errorf("contradiction at the ceiling: %d %s", code, body)
	}
	if err := meter.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	day := now.Format(time.DateOnly)
	use := written(t, db.Collection("tenants").Doc("100").Collection("usage").Doc(day))
	if use["requests"] != int64(9) || use["operations"] != int64(48) {
		t.Errorf("tenant use: %v", use)
	}
	if record := written(t, db.Collection("tenants").Doc("100")); record["owner_id"] != "7100" || record["provider"] != "github" || record["issuer"] != "issuer" {
		t.Errorf("tenant owner: %v", record)
	}
	if pool := written(t, db.Collection("admission").Doc("open").Collection("usage").Doc(day)); pool["operations"] != int64(78) {
		t.Errorf("pooled use: %v", pool)
	}
	// Another instance starts from what this one wrote.
	h.Meter = &Meter{Client: db, Open: meter.Open, Pool: meter.Pool, Now: meter.Now}
	if code, _ := ask("101"); code != 429 {
		t.Errorf("a new instance forgot the shared ceiling: %d", code)
	}
}

func TestMeterObjects(t *testing.T) {
	db := meteredTestDB(t)
	if os.Getenv("STORAGE_EMULATOR_HOST") == "" {
		t.Skip("storage emulator is required")
	}
	ctx := t.Context()
	objects, err := storage.NewClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objects.Close() })
	bucket := fmt.Sprintf("stoop-meter-%d", time.Now().UnixNano())
	if err := objects.Bucket(bucket).Create(ctx, "stoop-meter", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	blobs := &GCS{Client: objects, Bucket: bucket, ServiceAccount: "test@example.invalid", Sign: func(context.Context, []byte) ([]byte, error) { return make([]byte, 64), nil }}
	hash := idleHash(1)
	for _, tenant := range []string{"100", "42"} {
		w := blobs.object(blobs.blobName(tenant, hash)).NewWriter(ctx)
		w.CustomTime = now.AddDate(0, 0, -20)
		if _, err := w.Write([]byte(strings.Repeat("x", 100))); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	job := func(tenant string) ciauth.Identity {
		return ciauth.Identity{Tenant: tenant, RunID: "1", RunAttempt: 1, Trusted: true, ExpiresAt: now.Add(time.Hour).Unix()}
	}
	meter := &Meter{Client: db, Open: Limits{DailyDownloadBytes: 1000, MaxAgeDays: 2}}
	store := &Firestore{Client: db}
	h := &Handler{Enabled: true, Verifier: tenantVerifier{"100": job("100"), "42": job("42")}, Index: store, Blobs: blobs, Open: true, Allowlist: map[string]*int64{"42": nil}, Meter: meter}
	get := func(tenant string) (int, int) {
		code, body := jobRequest(h, tenant, "POST", "/v1/blobs:get", `{"hash":"`+hash+`"}`)
		var signed SignedURL
		if code != 200 {
			if body != `{"refusal":"quota"}` {
				t.Fatalf("%s: %d %s", tenant, code, body)
			}
			return code, 0
		}
		if err := json.Unmarshal([]byte(body), &signed); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(*signed.URL)
		if err != nil {
			t.Fatal(err)
		}
		life, err := strconv.Atoi(u.Query().Get("X-Goog-Expires"))
		if err != nil {
			t.Fatal(err)
		}
		return code, life
	}
	// A pooled tenant's signed reads are short, and each charges the object
	// and then its own response against the day's download bytes.
	reads := 0
	for ; reads < 20; reads++ {
		code, life := get("100")
		if code != 200 {
			break
		}
		if life > 60 {
			t.Fatalf("pooled signed read lasts %ds", life)
		}
	}
	if reads == 0 || reads >= 10 {
		t.Fatalf("1000 download bytes admitted %d reads of 100 bytes", reads)
	}
	if code, life := get("42"); code != 200 || life < 240 {
		t.Errorf("listed read: %d %ds", code, life)
	}

	// A renewal keeps a pooled tenant's object no longer than its maximum age.
	pooled, _, ok, err := meter.Admit(ctx, "101", true, Owner{}, false)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	w := blobs.object(blobs.blobName("101", hash)).NewWriter(ctx)
	w.CustomTime = now.AddDate(0, 0, -20)
	if _, err := w.Write([]byte("12345")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if found, err := blobs.Retain(pooled, "101", hash, now.AddDate(0, 0, 30)); err != nil || !found {
		t.Fatal(found, err)
	}
	attrs, err := blobs.object(blobs.blobName("101", hash)).Attrs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := blobCustomTime(attrs.Created.AddDate(0, 0, 2)); attrs.CustomTime.Unix() != want.Unix() {
		t.Errorf("renewed to %v, want %v", attrs.CustomTime, want)
	}
	if _, err := store.Reserve(pooled, "101", idleHash(2), 1000, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := meter.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	usage := db.Collection("tenants").Doc("101").Collection("usage")
	stored := written(t, usage.Doc("stored"))["days"].(map[string]any)
	if stored[deleteDate(now.AddDate(0, 0, -20))] != int64(-5) || stored[deleteDate(attrs.CustomTime)] != int64(5) {
		t.Errorf("stored bytes: %v", stored)
	}
	use := written(t, usage.Doc(now.Format(time.DateOnly)))
	// The request, the object's read and change, and the reservation's datastore work.
	if use["upload_bytes"] != int64(1000) || use["operations"].(int64) <= requestUnits+objectReadUnits+objectChangeUnits {
		t.Errorf("tenant use: %v", use)
	}
}
