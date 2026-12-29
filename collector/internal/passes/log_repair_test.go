package passes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type repairBlobs struct {
	Blobs
	blobs map[string][]byte
}

func (b *repairBlobs) Retain(_ context.Context, _, hash string, _ time.Time) (bool, error) {
	_, ok := b.blobs[hash]
	return ok, nil
}

func (b *repairBlobs) Read(_ context.Context, _, hash string, _ int64) ([]byte, error) {
	if v, ok := b.blobs[hash]; ok {
		return v, nil
	}
	return nil, ErrNotFound
}

type repairIndex struct {
	Index
	old    storedPass
	writes int
}

func (i *repairIndex) Allow(context.Context, string, time.Time) (bool, error) { return true, nil }
func (i *repairIndex) Publish(_ context.Context, _ string, env Envelope, origin Origin, now time.Time) error {
	if !i.old.ExpireAt.After(now) {
		return ErrInvalid
	}
	var duration *int64
	if env.DurationMS != nil {
		v := int64(*env.DurationMS)
		duration = &v
	}
	updates, _, err := publishDuplicateUpdates(i.old, env, origin, duration)
	if err != nil {
		return err
	}
	for _, u := range updates {
		switch u.Path {
		case "duration_ms":
			i.old.DurationMS = u.Value.(*int64)
		case "pass.proof_hash":
			i.old.Pass.ProofHash = u.Value.(string)
		case "pass.origin":
			i.old.Pass.Origin = u.Value.(Origin)
		case "manifest":
			i.old.Manifest = u.Value.(string)
		case "reuses":
			i.old.Reuses = nil
		case "environments":
			i.old.Environments = nil
		case "log_verified":
			v := u.Value.(bool)
			i.old.LogVerified = &v
		default:
			return fmt.Errorf("unexpected update %s", u.Path)
		}
	}
	i.writes++
	return nil
}

func TestLogRepairThroughHandler(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pathHash := strings.Repeat("a", 64)
	proofHash := strings.Repeat("b", 64)
	logHash := strings.Repeat("c", 64)
	oldHash := strings.Repeat("d", 64)
	env := Envelope{Key: "task", Signature: "s-" + strings.Repeat("f", 64), Pathset: Pathset{ID: "ps-" + pathHash, BlobHash: pathHash}, Content: "c-" + strings.Repeat("e", 64), ProofHash: proofHash, Created: uint64(now.Unix())}
	duration := uint64(9)
	env.DurationMS = &duration
	proof := func(log any) []byte {
		b, _ := json.Marshal(map[string]any{"v": 1, "proof": map[string]any{"created": env.Created, "log": log}})
		return b
	}
	original := storedPass{Pass: Pass{Signature: env.Signature, ProofHash: oldHash, Origin: Origin{RunID: "1", RunAttempt: 1}}, Pathset: env.Pathset.ID, Content: env.Content, ExpireAt: now.Add(2 * time.Hour)}
	run := func(env Envelope, log any, object []byte, old storedPass) (*httptest.ResponseRecorder, *repairIndex) {
		t.Helper()
		index := &repairIndex{old: old}
		data := map[string][]byte{pathHash: []byte("pathset"), proofHash: proof(log)}
		if object != nil {
			data[logHash] = object
		}
		h := &Handler{Enabled: true, Idle: 5 * day, Verifier: testVerifier{&now}, Index: index, Blobs: &repairBlobs{blobs: data}, Allowlist: map[string]*int64{"42": nil}, Now: func() time.Time { return now }}
		body, e := json.Marshal(env)
		if e != nil {
			t.Fatal(e)
		}
		req := httptest.NewRequest(http.MethodPut, "/v1/passes", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer 42:2")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w, index
	}
	valid := map[string]any{"v": 1, "object": logHash, "size": 3, "bytes": 2}
	t.Run("opt in repairs legacy without changing expiry", func(t *testing.T) {
		e := env
		e.RepairLogless = true
		w, i := run(e, valid, []byte("log"), original)
		if w.Code != http.StatusNoContent || i.old.Pass.ProofHash != proofHash || i.old.Pass.Origin.RunID != "2" || i.old.LogVerified == nil || !*i.old.LogVerified || !i.old.ExpireAt.Equal(original.ExpireAt) || i.old.Pathset != original.Pathset || i.old.Content != original.Content {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
	t.Run("repair clears witnesses but preserves producers", func(t *testing.T) {
		old := original
		old.Reuses = []Reuse{{Origin: Origin{RunID: "8", RunAttempt: 1, JobID: "9"}, ProofHash: oldHash}}
		old.Producers = []Producer{{Origin: Origin{RunID: "3", RunAttempt: 1}, ProofHash: oldHash}}
		e := env
		e.RepairLogless = true
		w, i := run(e, valid, []byte("log"), old)
		if w.Code != http.StatusNoContent || len(i.old.Reuses) != 0 ||
			!reflect.DeepEqual(i.old.Producers, old.Producers) || i.old.Pass.ProofHash != proofHash {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
		if _, err := candidateFromStored(e.Signature, i.old); err != nil {
			t.Fatalf("repaired candidate rejected: %v", err)
		}
	})
	t.Run("empty log is confirmed", func(t *testing.T) {
		e := env
		e.RepairLogless = true
		w, i := run(e, map[string]any{"v": 1}, nil, original)
		if w.Code != 204 || i.old.Pass.ProofHash != proofHash {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
	t.Run("ordinary duplicate remains idempotent", func(t *testing.T) {
		old := original
		old.Reuses = []Reuse{{Origin: Origin{RunID: "8", RunAttempt: 1, JobID: "9"}, ProofHash: oldHash}}
		old.Producers = []Producer{{Origin: Origin{RunID: "3", RunAttempt: 1}, ProofHash: oldHash}}
		w, i := run(env, valid, []byte("log"), old)
		if w.Code != 204 || i.old.Pass.ProofHash != oldHash || i.old.Pass.Origin.RunID != "1" || i.old.LogVerified != nil ||
			!reflect.DeepEqual(i.old.Reuses, old.Reuses) || !reflect.DeepEqual(i.old.Producers, old.Producers) {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
	for _, tc := range []struct {
		name   string
		log    any
		object []byte
		code   int
	}{
		{"missing log", nil, nil, 422},
		{"bad version", map[string]any{"v": 2}, nil, 422},
		{"missing object", valid, nil, 404},
		{"incorrect length", valid, []byte("long"), 422},
		{"malformed object", map[string]any{"v": 1, "object": "bad", "size": 1, "bytes": 1}, []byte("x"), 422},
		{"invalid empty log", map[string]any{"v": 1, "bytes": 1}, nil, 422},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := env
			e.RepairLogless = true
			w, i := run(e, tc.log, tc.object, original)
			if w.Code != tc.code || i.writes != 0 {
				t.Fatalf("status=%d writes=%d", w.Code, i.writes)
			}
		})
	}
	t.Run("repair cannot shorten coverage", func(t *testing.T) {
		old := original
		old.ExpireAt = now.Add(6 * day)
		e := env
		e.RepairLogless = true
		w, i := run(e, valid, []byte("log"), old)
		if w.Code != 204 || i.old.Pass.ProofHash != oldHash || i.old.LogVerified != nil || !i.old.ExpireAt.Equal(old.ExpireAt) {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
	t.Run("contested remains vetoed", func(t *testing.T) {
		old := original
		old.Pass.ContestedBy = &Origin{RunID: "3", RunAttempt: 1}
		e := env
		e.RepairLogless = true
		w, i := run(e, valid, []byte("log"), old)
		if w.Code != 204 || i.old.Pass.ProofHash != oldHash || !reflect.DeepEqual(i.old.Pass.ContestedBy, old.Pass.ContestedBy) {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
	t.Run("mismatched inputs never replace", func(t *testing.T) {
		old := original
		old.Content = "c-" + strings.Repeat("9", 64)
		e := env
		e.RepairLogless = true
		w, i := run(e, valid, []byte("log"), old)
		if w.Code != 204 || i.old.Pass.ProofHash != oldHash {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
	t.Run("post upgrade duplicates remain idempotent", func(t *testing.T) {
		old := original
		v := false
		old.LogVerified = &v
		e := env
		e.RepairLogless = true
		w, i := run(e, valid, []byte("log"), old)
		if w.Code != 204 || i.old.Pass.ProofHash != oldHash {
			t.Fatalf("status=%d record=%+v", w.Code, i.old)
		}
	})
}
