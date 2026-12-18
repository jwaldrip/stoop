package passes

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const day = 24 * time.Hour

func idleHash(n int) string { return fmt.Sprintf("%064x", n) }

func idleRequest(t *testing.T, h *Handler, repo, method, path string, body any, want int) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+repo+":11")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s for %s: got %d (%s), want %d", method, path, repo, w.Code, w.Body.String(), want)
	}
	return w
}

func sealedPublication(now time.Time) map[string]any {
	return map[string]any{
		"key": "sk1-" + idleHash(1), "signature": "s-" + idleHash(2), "content": "c-" + idleHash(3),
		"pathset": Pathset{ID: "ps-" + idleHash(4), BlobHash: idleHash(4)}, "proof_hash": idleHash(5),
		"sealed_proof": idleHash(6), "sealed_pathset": idleHash(7), "created": now.Unix(),
		"blobs": []string{idleHash(6), idleHash(7), idleHash(8)},
	}
}

func TestPublishManifestThroughHandler(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	index := &sealedIndex{}
	blobs := &sealedBlobs{objects: map[string]map[string][]byte{"100": {idleHash(6): {}, idleHash(7): {}}}}
	h := &Handler{Enabled: true, Sealed: true, Idle: 5 * day, Verifier: testVerifier{&now}, Index: index, Blobs: blobs, Allowlist: map[string]int64{"100": RepoQuota}, Now: func() time.Time { return now }}
	body := sealedPublication(now)
	put := func(code int) { idleRequest(t, h, "100", "PUT", "/v1/passes", body, code) }
	body["blobs"] = []string{idleHash(8)}
	put(204)
	if got := hex.EncodeToString(index.last.blobs); got != idleHash(6)+idleHash(7)+idleHash(8) || index.last.manifest == "" || index.last.idle != 5*day {
		t.Fatalf("wrong sealed dependencies or deadline: %s %v", got, index.last.idle)
	}
	// Even at the limit, publication checks only the two anchors. The other
	// objects are verified on upload and must be retained before an extension.
	hashes := make([]string, maxTrackedBlobs)
	for i := range hashes {
		hashes[i] = idleHash(i + 6)
	}
	body["blobs"] = hashes
	put(204)
	if len(index.last.blobs) != 32*maxTrackedBlobs {
		t.Fatalf("truncated manifest: %d bytes", len(index.last.blobs))
	}
	for _, invalid := range []any{nil, []string{}, "hash", []any{nil}, []string{"../bad"}, []string{idleHash(6), "bad"}, append(hashes, idleHash(99999))} {
		body["blobs"] = invalid
		put(400)
	}
	delete(body, "blobs")
	put(204)
	if index.last.manifest != "" || index.last.blobs != nil || index.published != 3 {
		t.Fatalf("legacy publisher or rejected input wrote unexpected state: %+v", index)
	}
	body["sealed_proof"] = nil
	put(400)
}

// Record deadlines only after the storage implementation accepted them.
type recordingBlobs struct {
	Blobs
	mu       sync.Mutex
	retained map[string]time.Time
	err      error
}

func (b *recordingBlobs) Retain(ctx context.Context, repo, hash string, until time.Time) (bool, error) {
	if b.err != nil {
		return false, b.err
	}
	ok, err := b.Blobs.Retain(ctx, repo, hash, until)
	if ok && err == nil {
		b.mu.Lock()
		b.retained[repo+"/"+hash] = until
		b.mu.Unlock()
	}
	return ok, err
}

type usageIndex struct {
	sealedIndex
	item storedPass
}

func (i *usageIndex) Use(_ context.Context, repo string, u Usage, retain func(map[string]struct{}, time.Time) error) error {
	if repo != "100" || u.Key != "sk1-"+idleHash(1) || u.Signature != i.item.Pass.Signature {
		return ErrNotFound
	}
	until, err := u.deadline(i.item, u.now())
	if err != nil || !until.After(i.item.ExpireAt) {
		return err
	}
	if err := retain(map[string]struct{}{idleHash(6): {}, idleHash(7): {}}, until); err != nil {
		return err
	}
	i.item.ExpireAt = until
	return nil
}

func TestUseThroughHandler(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	ceiling, now := start.Add(Retention), start.Add(day)
	body := sealedPublication(start)
	use := Usage{Key: body["key"].(string), Signature: body["signature"].(string), ProofHash: idleHash(5)}
	index := &usageIndex{item: storedPass{
		Pass:    Pass{Signature: use.Signature, ProofHash: use.ProofHash, Origin: Origin{RunID: "11", RunAttempt: 1}},
		Pathset: "ps-" + idleHash(4), Content: "c-" + idleHash(3), Manifest: idleHash(10),
		ExpireAt: start.Add(5 * day), RetainUntil: &ceiling,
	}}
	objects := map[string][]byte{idleHash(6): {}}
	blobs := &recordingBlobs{Blobs: &sealedBlobs{objects: map[string]map[string][]byte{"100": objects}}, retained: map[string]time.Time{}}
	h := &Handler{Enabled: true, Sealed: true, Idle: 5 * day, Verifier: testVerifier{&now}, Index: index, Blobs: blobs, Allowlist: map[string]int64{"100": RepoQuota, "200": RepoQuota}, Now: func() time.Time { return now }}
	post := func(repo string, request any, code int) {
		idleRequest(t, h, repo, "POST", "/v1/passes:use", request, code)
	}
	for _, invalid := range []any{
		Usage{Key: "plain", Signature: use.Signature, ProofHash: use.ProofHash},
		Usage{Key: use.Key, Signature: "bad", ProofHash: use.ProofHash},
		Usage{Key: use.Key, Signature: use.Signature},
		map[string]any{"key": use.Key, "signature": use.Signature, "proof_hash": use.ProofHash, "now": 1},
	} {
		post("100", invalid, 400)
	}
	idleRequest(t, h, "100", "PUT", "/v1/passes:use", use, 405)
	post("200", use, 404)
	post("300", use, 404)
	stale := use
	stale.ProofHash = idleHash(9)
	post("100", stale, 404)
	index.item.Pass.ContestedBy = &Origin{RunID: "22", RunAttempt: 1}
	post("100", use, 409)
	index.item.Pass.ContestedBy = nil
	index.item.RetainUntil = nil
	post("100", use, 204)
	index.item.RetainUntil = &ceiling
	index.item.Producers = []Producer{{Origin: Origin{RunID: "33", RunAttempt: 1}, ProofHash: idleHash(11)}}
	post("100", use, 204)
	index.item.Producers = nil
	if len(blobs.retained) != 0 {
		t.Fatal("ineligible use refreshed a blob")
	}
	post("100", use, 404) // missing second object
	objects[idleHash(7)] = nil
	blobs.err = errors.New("object store unavailable")
	post("100", use, 503)
	blobs.err = nil
	if !index.item.ExpireAt.Equal(start.Add(5 * day)) {
		t.Fatalf("refused use extended pass: %v", index.item.ExpireAt)
	}
	post("100", use, 204)
	if !index.item.ExpireAt.Equal(now.Add(5*day)) || len(blobs.retained) != 2 {
		t.Fatalf("use deadline=%v retained=%v", index.item.ExpireAt, blobs.retained)
	}
	now = start.Add(6*day - time.Second)
	post("100", use, 204)
	if !index.item.ExpireAt.Equal(ceiling) || !blobs.retained["100/"+idleHash(6)].Equal(ceiling) || !blobs.retained["100/"+idleHash(7)].Equal(ceiling) {
		t.Fatalf("ceiling violated: %v %v", index.item.ExpireAt, blobs.retained)
	}
	now = ceiling
	clear(blobs.retained)
	post("100", use, 404)
	if len(blobs.retained) != 0 {
		t.Fatal("expired use refreshed blobs")
	}
}
