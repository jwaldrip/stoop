package passes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

func readIdleRow(t *testing.T, ref *firestore.DocumentRef, row any) {
	t.Helper()
	doc, err := ref.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.DataTo(row); err != nil {
		t.Fatal(err)
	}
}

// Called by TestSharedPassEmulators after both verified objects exist.
func checkIdleObjects(t *testing.T, db *firestore.Client, storage *GCS, start time.Time, env Envelope) {
	now := start
	store := &Firestore{Client: db}
	blobs := &recordingBlobs{Blobs: storage, retained: map[string]time.Time{}}
	h := &Handler{Enabled: true, Idle: 5 * day, Verifier: testVerifier{&now}, Index: store, Blobs: blobs, Allowlist: map[string]int64{"110": RepoQuota}, Now: func() time.Time { return now }}
	body := struct {
		Envelope
		Blobs []string `json:"blobs"`
	}{env, []string{env.ProofHash, env.Pathset.BlobHash}}
	idleRequest(t, h, "110", "PUT", "/v1/passes", body, 204)
	for _, address := range body.Blobs {
		if !blobs.retained["110/"+address].Equal(start.Add(5 * day)) {
			t.Fatalf("publication did not retain %s: %v", address, blobs.retained)
		}
	}
	now = start.Add(5 * time.Minute)
	idleRequest(t, h, "110", "PUT", "/v1/passes", body, 204)
	clear(blobs.retained)
	now = start.Add(day + time.Hour)
	idleRequest(t, h, "110", "POST", "/v1/pathsets", map[string]string{"key": env.Key}, 200)
	idleRequest(t, h, "110", "POST", "/v1/passes:candidates", map[string]string{"key": env.Key}, 200)
	idleRequest(t, h, "110", "POST", "/v1/passes:find", map[string]any{"key": env.Key, "probes": []Probe{{Pathset: env.Pathset.ID, Content: env.Content}}}, 200)
	idleRequest(t, h, "110", "POST", "/v1/blobs:get", map[string]string{"hash": env.ProofHash}, 200)
	ref := store.key("110", env.Key).Collection("passes").Doc(env.Signature)
	var row storedPass
	readIdleRow(t, ref, &row)
	if !row.ExpireAt.Equal(start.Add(5*day)) || len(blobs.retained) != 0 {
		t.Fatalf("duplicate or lookup refreshed evidence: %v %v", row.ExpireAt, blobs.retained)
	}
	use := Usage{Key: env.Key, Signature: env.Signature, ProofHash: env.ProofHash}
	idleRequest(t, h, "110", "POST", "/v1/passes:use", use, 204)
	readIdleRow(t, ref, &row)
	hard := start.Add(Retention)
	if !row.ExpireAt.Equal(now.Add(5*day)) || !blobs.retained["110/"+env.ProofHash].Equal(hard) || !blobs.retained["110/"+env.Pathset.BlobHash].Equal(hard) {
		t.Fatalf("use failed to protect through ceiling: %v %v", row.ExpireAt, blobs.retained)
	}
	clear(blobs.retained)
	now = now.Add(time.Hour)
	h.Idle = 0
	idleRequest(t, h, "110", "POST", "/v1/passes:use", use, 204)
	readIdleRow(t, ref, &row)
	if !row.ExpireAt.Equal(hard) || len(blobs.retained) != 0 {
		t.Fatalf("rollback refreshed already covered objects or exceeded the ceiling: %v %v", row.ExpireAt, blobs.retained)
	}
	idleRequest(t, h, "110", "POST", "/v1/blobs:missing", map[string]any{"hash": env.ProofHash, "size": 1}, 200)
	idleRequest(t, h, "110", "POST", "/v1/blobs:finalize", map[string]string{"hash": env.Pathset.BlobHash}, 204)
	idleRequest(t, h, "110", "POST", "/v1/blobs:finalize", map[string]string{"hash": idleHash(999)}, 404)
	for _, address := range body.Blobs {
		if !blobs.retained["110/"+address].Equal(now.Add(day)) {
			t.Fatalf("reused object %s did not get the short bridge: %v", address, blobs.retained)
		}
	}
}

func TestIdlePassEmulator(t *testing.T) {
	fire := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if fire == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("Firestore emulator is required")
		}
		t.Skip("Firestore emulator is required")
	}
	loopback(t, fire, false)
	ctx := context.Background()
	db, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-idle-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &Firestore{Client: db}
	start := time.Now().UTC().Truncate(day).Add(time.Hour)
	now := start
	objects := map[string][]byte{}
	for i := 6; i < 30; i++ {
		objects[idleHash(i)] = nil
	}
	blobs := &recordingBlobs{Blobs: &sealedBlobs{objects: map[string]map[string][]byte{"100": objects}}, retained: map[string]time.Time{}}
	h := &Handler{Enabled: true, Sealed: true, Idle: 5 * day, Verifier: testVerifier{&now}, Index: store, Blobs: blobs, Allowlist: map[string]int64{"100": RepoQuota, "200": RepoQuota}, Now: func() time.Time { return now }}
	post := func(path string, body any, code int) { idleRequest(t, h, "100", "POST", path, body, code) }
	put := func(body map[string]any) {
		t.Helper()
		body["created"] = now.Unix()
		idleRequest(t, h, "100", "PUT", "/v1/passes", body, 204)
	}
	body := sealedPublication(now)
	use := Usage{Key: body["key"].(string), Signature: body["signature"].(string), ProofHash: idleHash(5), now: h.now, idle: h.Idle}
	key := store.key("100", use.Key)
	ref := key.Collection("passes").Doc(use.Signature)
	check := func(sig string, expiry, hard time.Time) storedPass {
		t.Helper()
		var row storedPass
		readIdleRow(t, key.Collection("passes").Doc(sig), &row)
		if !row.ExpireAt.Equal(expiry) || row.RetainUntil == nil || !row.RetainUntil.Equal(hard) {
			t.Fatalf("%s expiry=%v ceiling=%v, want %v %v", sig, row.ExpireAt, row.RetainUntil, expiry, hard)
		}
		return row
	}
	checkPathset := func(want time.Time) {
		t.Helper()
		var ps storedPathset
		readIdleRow(t, key.Collection("pathsets").Doc("ps-"+idleHash(4)), &ps)
		if !ps.ExpireAt.Equal(want) {
			t.Fatalf("pathset expiry=%v want %v", ps.ExpireAt, want)
		}
	}
	put(body)
	initial, hard := start.Add(5*day), start.Add(Retention)
	first := check(use.Signature, initial, hard)
	checkPathset(initial)
	if first.Manifest == "" {
		t.Fatal("no manifest for winner")
	}
	// A maximum-sized manifest per producer must not enlarge the pass row.
	large := sealedPublication(now)
	large["signature"] = "s-" + idleHash(50)
	for n := range 2 {
		hashes := make([]string, maxTrackedBlobs)
		hashes[0], hashes[1] = idleHash(6+n*3), idleHash(7)
		for i := 2; i < len(hashes); i++ {
			hashes[i] = idleHash(100 + n*len(hashes) + i)
			objects[hashes[i]] = nil
		}
		large["blobs"], large["proof_hash"], large["sealed_proof"] = hashes, idleHash(51+n), hashes[0]
		clear(blobs.retained)
		put(large)
		if len(blobs.retained) != maxTrackedBlobs {
			t.Fatalf("published %d of %d objects", len(blobs.retained), maxTrackedBlobs)
		}
	}
	big := check(large["signature"].(string), initial, hard)
	if len(big.Producers) != 1 {
		t.Fatalf("lost large producer: %+v", big.Producers)
	}
	for _, id := range []string{big.Manifest, big.Producers[0].Manifest} {
		var m storedManifest
		readIdleRow(t, key.Collection("passes").Doc(big.Pass.Signature).Collection("passes").Doc(id), &m)
		if len(m.Blobs) != maxTrackedBlobs*32 || !m.ExpireAt.Equal(initial) || !m.ProtectedUntil.Equal(hard) {
			t.Fatalf("incomplete manifest: %d, %v", len(m.Blobs), m.ExpireAt)
		}
	}
	legacy := sealedPublication(now)
	legacy["signature"] = "s-" + idleHash(60)
	delete(legacy, "blobs")
	put(legacy)
	legacyUse := use
	legacyUse.Signature = legacy["signature"].(string)
	now = start.Add(day)
	post("/v1/passes:use", legacyUse, 204)
	check(legacyUse.Signature, initial, hard)
	// Simulate a row from before idle eviction, then rediscover the proof.
	legacyRef := key.Collection("passes").Doc(legacyUse.Signature)
	if _, err := legacyRef.Update(ctx, []firestore.Update{{Path: "retain_until", Value: firestore.Delete}, {Path: "expire_at", Value: hard}}); err != nil {
		t.Fatal(err)
	}
	legacy["blobs"] = body["blobs"]
	put(legacy)
	post("/v1/passes:use", legacyUse, 204)
	var prior storedPass
	readIdleRow(t, legacyRef, &prior)
	if !prior.ExpireAt.Equal(hard) || prior.RetainUntil != nil || prior.Manifest != "" {
		t.Fatalf("rediscovery pinned legacy row: %+v", prior)
	}
	idleRequest(t, h, "200", "POST", "/v1/passes:use", use, 404)
	post("/v1/passes:use", Usage{Key: use.Key, Signature: use.Signature, ProofHash: idleHash(900)}, 404)
	// Rotate one alternate out. Its manifest must not be kept alive by a
	// different producer, even though all eight share a pathset.
	var rotated string
	for i := range 8 {
		body["proof_hash"], body["sealed_proof"] = idleHash(100+i), idleHash(10+i)
		body["blobs"] = []string{idleHash(10 + i), idleHash(7), idleHash(20 + i)}
		put(body)
		row := check(use.Signature, initial, hard)
		if row.Pass.ProofHash != use.ProofHash || row.Manifest != first.Manifest || len(row.Producers) != min(i+1, 7) {
			t.Fatalf("duplicate changed winner or lost alternate: %+v", row)
		}
		if i == 0 {
			rotated = row.Producers[0].Manifest
		}
	}
	clear(blobs.retained)
	page := idleRequest(t, h, "100", "POST", "/v1/passes:candidates", map[string]string{"key": use.Key}, 200)
	if bytes.Contains(page.Body.Bytes(), []byte("manifest")) || bytes.Contains(page.Body.Bytes(), []byte("retain_until")) || bytes.Contains(page.Body.Bytes(), []byte(idleHash(27))) {
		t.Fatal("internal retention state escaped in candidates")
	}
	alt := use
	alt.ProofHash = idleHash(100)
	post("/v1/passes:use", alt, 404)
	if len(blobs.retained) != 0 {
		t.Fatal("lookup or ineligible use refreshed files")
	}
	alt.ProofHash = idleHash(107)
	manifest := ref.Collection("passes").Doc(first.Manifest)
	if _, err := manifest.Update(ctx, []firestore.Update{{Path: "retain_until", Value: hard.Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	post("/v1/passes:use", alt, 422)
	if len(blobs.retained) != 0 {
		t.Fatal("mismatched manifest generation reached object storage")
	}
	if _, err := manifest.Update(ctx, []firestore.Update{{Path: "retain_until", Value: hard}}); err != nil {
		t.Fatal(err)
	}
	delete(objects, idleHash(8))
	post("/v1/passes:use", alt, 404)
	check(use.Signature, initial, hard)
	checkPathset(initial)
	objects[idleHash(8)] = nil
	blobs.err = context.DeadlineExceeded
	post("/v1/passes:use", alt, 503)
	blobs.err = nil
	check(use.Signature, initial, hard)
	checkPathset(initial)
	clear(blobs.retained)
	post("/v1/passes:use", alt, 204)
	until := now.Add(5 * day)
	row := check(use.Signature, until, hard)
	checkPathset(until)
	// Only the original winner lacks coverage for this date. Its alternates
	// were published a day later and already have it.
	if len(blobs.retained) != 3 || !blobs.retained["100/"+idleHash(8)].Equal(hard) {
		t.Fatalf("wrong dependency set: %v", blobs.retained)
	}
	for id, want := range map[string]time.Time{first.Manifest: until, row.Producers[0].Manifest: until, rotated: initial} {
		var m storedManifest
		readIdleRow(t, ref.Collection("passes").Doc(id), &m)
		if !m.ExpireAt.Equal(want) || (id == first.Manifest && !m.ProtectedUntil.Equal(hard)) {
			t.Fatalf("manifest %s expiry %v want %v, coverage %v", id, m.ExpireAt, want, m.ProtectedUntil)
		}
	}
	clear(blobs.retained)
	largeUse := Usage{Key: use.Key, Signature: big.Pass.Signature, ProofHash: big.Pass.ProofHash}
	post("/v1/passes:use", largeUse, 204)
	check(largeUse.Signature, until, hard)
	now = now.Add(time.Hour)
	post("/v1/passes:use", use, 204)
	check(use.Signature, now.Add(5*day), hard)
	if len(blobs.retained) != 0 {
		t.Fatalf("large or same-day use renewed %d protected objects", len(blobs.retained))
	}
	now = start.Add(3 * day)
	sibling := sealedPublication(now)
	sibling["signature"] = "s-" + idleHash(80)
	put(sibling)
	clear(blobs.retained)
	post("/v1/passes:use", use, 204)
	check(use.Signature, hard, hard)
	if len(blobs.retained) != 15 || !blobs.retained["100/"+idleHash(27)].Equal(hard) ||
		!blobs.retained["100/"+idleHash(8)].IsZero() || !blobs.retained["100/"+idleHash(20)].IsZero() {
		t.Fatalf("use did not renew just the seven live alternates: %v", blobs.retained)
	}
	checkPathset(now.Add(5 * day)) // sibling lives longer
	other := use
	other.Signature = sibling["signature"].(string)
	now = now.Add(day)
	// A contradiction arriving while storage is being renewed wins.
	err = store.Use(ctx, "100", other, func(_ map[string]struct{}, _ time.Time) error {
		return store.Contradict(ctx, "100", other.Key, other.Signature, Origin{RunID: "22", RunAttempt: 1}, now)
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("concurrent veto: %v", err)
	}
	post("/v1/passes:use", other, 409)
	check(other.Signature, start.Add(10*day), start.Add(10*day))
	checkPathset(start.Add(10 * day))
	veto := use
	veto.Signature = "s-" + idleHash(81)
	post("/v1/contradictions", map[string]string{"key": veto.Key, "signature": veto.Signature}, 204)
	post("/v1/passes:use", veto, 404)
	sibling["signature"] = veto.Signature
	put(sibling)
	post("/v1/passes:use", veto, 409)
	check(veto.Signature, now.Add(Retention), now.Add(Retention))
	now = until
	clear(blobs.retained)
	post("/v1/passes:use", largeUse, 404)
	page = idleRequest(t, h, "100", "POST", "/v1/passes:candidates", map[string]string{"key": use.Key}, 200)
	if bytes.Contains(page.Body.Bytes(), []byte(big.Pass.Signature)) || !bytes.Contains(page.Body.Bytes(), []byte(use.Signature)) || len(blobs.retained) != 0 {
		t.Fatal("idle pass remained usable or hid the refreshed pass")
	}
	now = hard
	post("/v1/passes:use", use, 404)
	check(use.Signature, hard, hard)
	// An old use must not extend a fresh generation of the same proof.
	fresh := sealedPublication(now)
	put(fresh)
	now = now.Add(day)
	err = store.Use(ctx, "100", use, func(_ map[string]struct{}, _ time.Time) error {
		now = hard.Add(5 * day)
		put(fresh)
		return nil
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale use crossed generations: %v", err)
	}
	check(use.Signature, now.Add(5*day), now.Add(Retention))
	now = now.Add(day)
	err = store.Use(ctx, "100", use, func(_ map[string]struct{}, _ time.Time) error {
		now = now.Add(4 * day)
		return nil
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("use resurrected a pass that expired during retention: %v", err)
	}
	check(use.Signature, now, now.Add(2*day))

	h.Idle = 0
	put(fresh)
	rollbackExpiry := now.Add(Retention)
	check(use.Signature, rollbackExpiry, rollbackExpiry)
	if !blobs.retained["100/"+idleHash(8)].Equal(rollbackExpiry) {
		t.Fatal("rollback did not protect the new publication for seven days")
	}
	h.Idle = 5 * day
	now = now.Add(day)
	fresh["proof_hash"], fresh["sealed_proof"] = idleHash(80), idleHash(10)
	fresh["blobs"] = []string{idleHash(10), idleHash(7)}
	put(fresh)
	if got := check(use.Signature, rollbackExpiry, rollbackExpiry); len(got.Producers) != 0 {
		t.Fatal("shorter revision attached an underprotected producer")
	}

	// Exercise the largest renewable set: eight full manifests sharing
	// only their pathset. A second extension needs no storage requests.
	batch := sealedPublication(now)
	batch["signature"] = "s-" + idleHash(900)
	for n := range 8 {
		hashes := make([]string, 1024)
		hashes[0] = idleHash(7)
		for i := 1; i < len(hashes); i++ {
			hashes[i] = idleHash(20000 + n*len(hashes) + i)
			objects[hashes[i]] = nil
		}
		batch["blobs"], batch["proof_hash"], batch["sealed_proof"] = hashes, idleHash(901+n), hashes[1]
		put(batch)
	}
	batchUse := Usage{Key: use.Key, Signature: batch["signature"].(string), ProofHash: idleHash(908)}
	batchHard := now.Add(Retention)
	clear(blobs.retained)
	now = now.Add(day)
	post("/v1/passes:use", batchUse, 204)
	check(batchUse.Signature, now.Add(5*day), batchHard)
	if len(blobs.retained) != 8*1023+1 {
		t.Fatalf("renewed %d unique dependencies at the limit", len(blobs.retained))
	}
	clear(blobs.retained)
	now = now.Add(day)
	post("/v1/passes:use", batchUse, 204)
	check(batchUse.Signature, batchHard, batchHard)
	if len(blobs.retained) != 0 {
		t.Fatalf("repeated %d renewals despite hard coverage", len(blobs.retained))
	}
}
