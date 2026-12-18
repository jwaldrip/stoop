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
	now := time.Date(2026, 12, 1, 23, 30, 0, 0, time.UTC)
	index := &sealedIndex{}
	objects := map[string][]byte{idleHash(6): {}, idleHash(7): {}}
	blobs := &recordingBlobs{Blobs: &sealedBlobs{objects: map[string]map[string][]byte{"100": objects}}, retained: map[string]time.Time{}}
	h := &Handler{Enabled: true, Sealed: true, Idle: 5 * day, Verifier: testVerifier{&now}, Index: index, Blobs: blobs, Allowlist: map[string]int64{"100": RepoQuota}, Now: func() time.Time { return now }}
	probe := map[string]any{"hash": idleHash(6), "sealed": true, "size": 40}
	idleRequest(t, h, "100", "POST", "/v1/blobs:missing", probe, 200)
	if !blobs.retained["100/"+idleHash(6)].Equal(now.Add(day)) {
		t.Fatalf("probe exceeded upload bridge: %v", blobs.retained)
	}
	now = now.Add(70 * time.Minute)
	body := sealedPublication(now)
	put := func(code int) { idleRequest(t, h, "100", "PUT", "/v1/passes", body, code) }
	body["blobs"] = []string{idleHash(8)}
	put(404)
	objects[idleHash(8)] = nil
	blobs.err = context.DeadlineExceeded
	put(503)
	blobs.err = nil
	if index.published != 0 {
		t.Fatal("missing or timed out dependency published a pass")
	}
	clear(blobs.retained)
	put(204)
	for _, hash := range []string{idleHash(6), idleHash(7), idleHash(8)} {
		if !blobs.retained["100/"+hash].Equal(now.Add(5 * day)) {
			t.Fatalf("publication did not protect %s across midnight: %v", hash, blobs.retained)
		}
	}
	if got := hex.EncodeToString(index.last.blobs); got != idleHash(6)+idleHash(7)+idleHash(8) || index.last.manifest == "" || index.last.idle != 5*day {
		t.Fatalf("wrong sealed dependencies or deadline: %s %v", got, index.last.idle)
	}
	hashes := make([]string, maxTrackedBlobs)
	for i := range hashes {
		hashes[i] = idleHash(i + 6)
		objects[hashes[i]] = nil
	}
	for _, size := range []int{1024, 1025, 8192} {
		clear(blobs.retained)
		body["blobs"] = hashes[:size]
		put(204)
		want := now.Add(5 * day)
		if size > 1024 {
			want = now.Add(7 * day)
		}
		if len(index.last.blobs) != 32*size || len(blobs.retained) != size {
			t.Fatalf("size %d: manifest bytes=%d retained=%d", size, len(index.last.blobs), len(blobs.retained))
		}
		for _, hash := range hashes[:size] {
			if !blobs.retained["100/"+hash].Equal(want) {
				t.Fatalf("size %d: missing protection for %s through %v", size, hash, want)
			}
		}
	}
	for _, invalid := range []any{nil, []string{}, "hash", []any{nil}, []string{"../bad"}, []string{idleHash(6), "bad"}, append(hashes, idleHash(99999))} {
		body["blobs"] = invalid
		put(400)
	}
	delete(body, "blobs")
	clear(blobs.retained)
	h.Idle = 0
	put(204)
	if index.last.manifest != "" || index.last.blobs != nil || index.published != 5 || len(blobs.retained) != 2 ||
		!blobs.retained["100/"+idleHash(6)].Equal(now.Add(7*day)) || !blobs.retained["100/"+idleHash(7)].Equal(now.Add(7*day)) {
		t.Fatalf("legacy publisher or rollback retained unexpected state: %+v %v", index, blobs.retained)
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
	if err := retain(map[string]struct{}{idleHash(6): {}, idleHash(7): {}}, *i.item.RetainUntil); err != nil {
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
