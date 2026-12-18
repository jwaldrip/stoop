package passes

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStoredVetoOnlyRequiresCompleteReservedShape(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	origin := map[string]interface{}{"run_id": "1", "run_attempt": int64(1)}
	for _, tc := range []struct {
		name string
		data map[string]interface{}
		veto bool
		bad  bool
	}{
		{"ordinary pass", map[string]interface{}{"pass": map[string]interface{}{}}, false, false},
		{"valid veto", map[string]interface{}{"veto_only": true, "expire_at": now, "contested_by": origin}, true, false},
		{"missing expiry", map[string]interface{}{"veto_only": true, "contested_by": origin}, false, true},
		{"missing origin", map[string]interface{}{"veto_only": true, "expire_at": now}, false, true},
		{"missing attempt", map[string]interface{}{"veto_only": true, "expire_at": now, "contested_by": map[string]interface{}{"run_id": "1"}}, false, true},
		{"false marker", map[string]interface{}{"veto_only": false, "expire_at": now, "contested_by": origin}, false, true},
		{"pass masquerading as veto", map[string]interface{}{"veto_only": true, "expire_at": now, "contested_by": origin, "pass": map[string]interface{}{}}, false, true},
	} {
		veto, err := storedVetoOnly(tc.data)
		if veto != tc.veto || (err != nil) != tc.bad {
			t.Errorf("%s: veto=%v err=%v", tc.name, veto, err)
		}
	}
}

func TestSealedDuplicateProducersMergeAndRead(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	hash := func(n int) string { return fmt.Sprintf("%064x", n) }
	sig := "s-" + hash(1)
	path := Pathset{ID: "ps-" + hash(2), BlobHash: hash(2)}
	content := "c-" + hash(3)
	primary := Origin{RunID: "primary", RunAttempt: 1, Actor: "private", RepositoryID: "123"}
	old := storedPass{
		Pass:    Pass{Signature: sig, ProofHash: hash(4), Origin: primary},
		Pathset: path.ID, Content: content, ExpireAt: now.Add(Retention),
	}
	env := Envelope{Pathset: path, Content: content, sealed: true, protected: old.ExpireAt}
	apply := func(env Envelope, origin Origin) bool {
		t.Helper()
		updates, _, err := publishDuplicateUpdates(old, env, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		changed := false
		for _, update := range updates {
			if update.Path == "producers" {
				old.Producers = update.Value.([]Producer)
				changed = true
			}
			if update.Path == "expire_at" || update.Path == "retain_until" || update.Path == "manifest" || update.Path == "pass" || update.Path == "pass.origin" || update.Path == "pass.proof_hash" {
				t.Fatalf("duplicate changed primary or expiry: %s", update.Path)
			}
		}
		return changed
	}
	short := env
	short.ProofHash, short.protected = hash(999), old.ExpireAt.Add(-time.Second)
	if apply(short, Origin{RunID: "short", RunAttempt: 1}) {
		t.Fatal("attached producer with insufficient storage coverage")
	}
	env.ProofHash = old.Pass.ProofHash
	if apply(env, primary) {
		t.Fatal("primary repeated as alternate")
	}
	for i := 1; i <= 9; i++ {
		env.ProofHash = hash(100 + i)
		if !apply(env, Origin{RunID: fmt.Sprint(i), RunAttempt: 1, Actor: "private"}) {
			t.Fatalf("producer %d missing", i)
		}
	}
	if len(old.Producers) != 7 {
		t.Fatalf("producer cap: %d", len(old.Producers))
	}
	for i, producer := range old.Producers {
		want := fmt.Sprint(9 - i)
		if producer.Origin.RunID != want {
			t.Fatalf("producer %d: got %s want %s", i, producer.Origin.RunID, want)
		}
	}
	before := append([]Producer(nil), old.Producers...)
	env.ProofHash = hash(109)
	if apply(env, Origin{RunID: "9", RunAttempt: 1}) || !reflect.DeepEqual(before, old.Producers) {
		t.Fatal("duplicate alternate changed list")
	}
	env.ProofHash = hash(201)
	mismatch := env
	mismatch.Pathset.ID = "ps-" + hash(55)
	if apply(mismatch, Origin{RunID: "other", RunAttempt: 1}) {
		t.Fatal("different pathset added a producer")
	}
	mismatch = env
	mismatch.Content = "c-" + hash(55)
	if apply(mismatch, Origin{RunID: "other", RunAttempt: 1}) {
		t.Fatal("different content added a producer")
	}
	plain := env
	plain.sealed = false
	if apply(plain, Origin{RunID: "other", RunAttempt: 1}) {
		t.Fatal("plain duplicate added a producer")
	}
	old.Pass.ContestedBy = &Origin{RunID: "veto", RunAttempt: 2}
	if apply(env, Origin{RunID: "other", RunAttempt: 1}) || !reflect.DeepEqual(before, old.Producers) {
		t.Fatal("contested pass added a producer")
	}
	candidate, err := candidateFromStored(sig, old)
	if err != nil || candidate.ProofHash != hash(4) || candidate.Origin.RunID != "primary" || candidate.ContestedBy == nil || len(candidate.Producers) != 7 || !old.ExpireAt.Equal(now.Add(Retention)) {
		t.Fatalf("candidate=%+v error=%v", candidate, err)
	}
	encoded, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private") || strings.Contains(string(encoded), "repository_id") {
		t.Fatalf("internal origin fields leaked: %s", encoded)
	}
	var decoded struct {
		Producers []struct {
			Origin    map[string]any `json:"origin"`
			ProofHash string         `json:"proof_hash"`
		} `json:"producers"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil || len(decoded.Producers) != 7 || len(decoded.Producers[0].Origin) != 2 || decoded.Producers[0].ProofHash != hash(109) {
		t.Fatalf("producer wire format=%s error=%v", encoded, err)
	}
	old.Producers = nil
	candidate, err = candidateFromStored(sig, old)
	encoded, _ = json.Marshal(candidate)
	if err != nil || strings.Contains(string(encoded), `"producers"`) {
		t.Fatalf("empty producers serialized: %s error=%v", encoded, err)
	}
	old.Producers = []Producer{{Origin: Origin{RunID: "", RunAttempt: 1}, ProofHash: hash(5)}}
	if _, err := candidateFromStored(sig, old); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid producer accepted: %v", err)
	}
}

func TestStoredPassRowsMustCarryExpiryAndContestFields(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		data map[string]interface{}
		ok   bool
	}{
		{"uncontested", map[string]interface{}{"expire_at": now, "pass": map[string]interface{}{"contested_by": nil}}, true},
		{"contested", map[string]interface{}{"expire_at": now, "pass": map[string]interface{}{"contested_by": map[string]interface{}{"run_id": "1"}}}, true},
		{"short ceiling", map[string]interface{}{"expire_at": now, "retain_until": now.Add(-time.Hour), "pass": map[string]interface{}{"contested_by": nil}}, false},
		{"null ceiling", map[string]interface{}{"expire_at": now, "retain_until": nil, "pass": map[string]interface{}{"contested_by": nil}}, false},
		{"missing expiry", map[string]interface{}{"pass": map[string]interface{}{"contested_by": nil}}, false},
		{"zero expiry", map[string]interface{}{"expire_at": time.Time{}, "pass": map[string]interface{}{"contested_by": nil}}, false},
		{"wrong expiry type", map[string]interface{}{"expire_at": "soon", "pass": map[string]interface{}{"contested_by": nil}}, false},
		{"missing contest field", map[string]interface{}{"expire_at": now, "pass": map[string]interface{}{}}, false},
		{"missing pass map", map[string]interface{}{"expire_at": now}, false},
		{"empty row", map[string]interface{}{}, false},
	} {
		err := requireStoredFields(tc.data)
		if tc.ok && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", tc.name, err)
		}
	}
}
