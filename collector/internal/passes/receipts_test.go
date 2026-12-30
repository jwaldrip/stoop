package passes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

type receiptVectors struct {
	Put   json.RawMessage `json:"put"`
	Get   json.RawMessage `json:"get"`
	Reply json.RawMessage `json:"reply"`
}

func loadReceiptVectors(t *testing.T) receiptVectors {
	t.Helper()
	data, err := os.ReadFile("../../schema/job-receipt-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors receiptVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func receiptIdentity(now time.Time) ciauth.Identity {
	o := replayOrigin()
	return ciauth.Identity{Trusted: true, Provider: o.Provider, Tenant: o.RepositoryID, Repository: o.Repository, RunID: "10", RunAttempt: 1, Issuer: o.Issuer, Config: o.ConfigRef, JobWorkflowRef: o.JobWorkflowRef, Ref: o.Ref, SHA: o.SHA, WorkflowSHA: o.WorkflowSHA, Event: o.Event, Actor: o.Actor, JobID: "20", ExpiresAt: now.Add(time.Hour).Unix()}
}

type receiptMeter struct {
	*Firestore
	charges []int
}

func (s *receiptMeter) reserveRate(ctx context.Context, repo string, now time.Time, units int, limit time.Duration, claim func() bool) (time.Time, bool, error) {
	s.charges = append(s.charges, units)
	return s.Firestore.reserveRate(ctx, repo, now, units, limit, claim)
}

func TestReceiptEmulator(t *testing.T) {
	fire := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if fire == "" {
		t.Skip("Firestore emulator is required")
	}
	loopback(t, fire, false)
	ctx := t.Context()
	db, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-receipts-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC().Truncate(time.Microsecond)
	vectors := loadReceiptVectors(t)
	id := receiptIdentity(now)
	other := id
	other.Tenant = "43"
	badOrigin := id
	badOrigin.Repository = "other/repository"
	otherSHA := id
	otherSHA.SHA = strings.Repeat("b", 40)
	otherSHA.WorkflowSHA = otherSHA.SHA
	store := &receiptMeter{Firestore: &Firestore{Client: db}}
	h := Handler{Enabled: true, Sealed: true, Verifier: tenantVerifier{"one": id, "other": other, "bad": badOrigin, "other-sha": otherSHA}, Index: store, Blobs: tenantBlobs{}, Allowlist: map[string]*int64{"42": nil, "43": nil}, Now: func() time.Time { return now }}
	call := func(token, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("one", receiptPath, vectors.Put); w.Code != 204 {
		t.Fatalf("put: %d %s", w.Code, w.Body.String())
	}
	ref := store.receiptRef("42", receiptID{RunID: "10", RunAttempt: 1, JobID: "20"})
	first, err := ref.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if w := call("one", receiptPath, vectors.Put); w.Code != 204 {
		t.Fatalf("idempotent put: %d", w.Code)
	}
	again, err := ref.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !first.UpdateTime.Equal(again.UpdateTime) {
		t.Fatal("idempotent write changed document")
	}
	if w := call("one", receiptPath, []byte(`{"sealed":true,"receipt":"`+strings.Repeat("A", 64)+`"}`)); w.Code != 409 {
		t.Fatalf("conflict: %d", w.Code)
	}
	if w := call("other-sha", receiptPath, vectors.Put); w.Code != 409 {
		t.Fatalf("origin SHA conflict: %d", w.Code)
	}
	if w := call("bad", receiptPath, vectors.Put); w.Code != 400 {
		t.Fatalf("origin mismatch: %d", w.Code)
	}
	if w := call("bad", receiptBatchPath, vectors.Get); w.Code != 400 {
		t.Fatalf("read origin mismatch: %d", w.Code)
	}
	w := call("one", receiptBatchPath, vectors.Get)
	var actual, expected any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &actual) != nil || json.Unmarshal(vectors.Reply, &expected) != nil {
		t.Fatalf("vector response: %d %s", w.Code, w.Body.String())
	}
	a, _ := json.Marshal(actual)
	b, _ := json.Marshal(expected)
	if !bytes.Equal(a, b) {
		t.Fatalf("vector mismatch: %s != %s", a, b)
	}
	if strings.Contains(w.Body.String(), "private-owner") || strings.Contains(w.Body.String(), "private-repo") || strings.Contains(w.Body.String(), "private-actor") {
		t.Fatal("identity disclosed")
	}
	w = call("other", receiptBatchPath, vectors.Get)
	var absent struct {
		Results []receiptResult `json:"results"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &absent) != nil || len(absent.Results) != 2 || absent.Results[0].Receipt != "" || absent.Results[0].SHA != "" {
		t.Fatalf("tenant isolation: %d %s", w.Code, w.Body.String())
	}
	if _, err := ref.Update(ctx, []firestore.Update{{Path: "sha", Value: "damaged"}}); err != nil {
		t.Fatal(err)
	}
	w = call("one", receiptBatchPath, vectors.Get)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &absent) != nil || absent.Results[0].Refusal != "unavailable" || absent.Results[0].Receipt != "" {
		t.Fatalf("damaged: %d %s", w.Code, w.Body.String())
	}
	if w := call("one", receiptPath, vectors.Put); w.Code != 422 {
		t.Fatalf("damaged overwritten: %d", w.Code)
	}
	if _, err := ref.Update(ctx, []firestore.Update{{Path: "sha", Value: id.SHA}, {Path: "expire_at", Value: now.Add(-time.Second)}}); err != nil {
		t.Fatal(err)
	}
	w = call("one", receiptBatchPath, vectors.Get)
	absent.Results = nil
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &absent) != nil || absent.Results[0].Receipt != "" || absent.Results[0].Refusal != "" {
		t.Fatalf("expired: %d %s", w.Code, w.Body.String())
	}
	if w := call("one", receiptPath, []byte(`{"sealed":true,"receipt":"`+strings.Repeat("A", 64)+`"}`)); w.Code != 409 {
		t.Fatalf("expired conflict overwritten: %d", w.Code)
	}
	for _, body := range []string{
		`{"sealed":true,"sealed":true,"receipt":"` + strings.Repeat("A", 64) + `"}`,
		`{"Sealed":true,"receipt":"` + strings.Repeat("A", 64) + `"}`,
		`{"sealed":true,"receipt":"` + strings.Repeat("A", 64) + `="}`,
		`{"sealed":true,"receipt":"` + strings.Repeat("A", 52) + `"}`,
		`{"sealed":true,"receipt":"` + strings.Repeat("A", 22000) + `"}`,
		`{"sealed":true,"receipt":"` + strings.Repeat("A", 64) + `","job_id":"21"}`,
	} {
		if w := call("one", receiptPath, []byte(body)); w.Code != 400 {
			t.Fatalf("invalid put accepted: %d", w.Code)
		}
	}
	for _, body := range []string{
		`{"sealed":true,"jobs":[]}`,
		`{"sealed":true,"jobs":[{"run_id":"01","run_attempt":1,"job_id":"20"}]}`,
		`{"sealed":true,"jobs":[{"run_id":"10","run_attempt":0,"job_id":"20"}]}`,
		`{"sealed":true,"jobs":[{"run_id":"10","run_attempt":1,"job_id":"20"},{"run_id":"10","run_attempt":1,"job_id":"20"}]}`,
		`{"sealed":true,"jobs":[{"run_id":"10","run_attempt":1,"job_id":"20","sha":"x"}]}`,
	} {
		if w := call("one", receiptBatchPath, []byte(body)); w.Code != 400 {
			t.Fatalf("invalid batch accepted: %d", w.Code)
		}
	}
	jobs := make([]receiptID, 17)
	for i := range jobs {
		jobs[i] = receiptID{RunID: "10", RunAttempt: 1, JobID: fmt.Sprint(i + 1)}
	}
	body, _ := json.Marshal(struct {
		Sealed bool        `json:"sealed"`
		Jobs   []receiptID `json:"jobs"`
	}{true, jobs})
	if w := call("one", receiptBatchPath, body); w.Code != 200 {
		t.Fatalf("17-job batch: %d", w.Code)
	}
	if store.charges[len(store.charges)-1] != 2 {
		t.Fatalf("17-job batch charge: %v", store.charges)
	}
	jobs = make([]receiptID, 257)
	for i := range jobs {
		jobs[i] = receiptID{RunID: "10", RunAttempt: 1, JobID: fmt.Sprint(i + 1)}
	}
	body, _ = json.Marshal(struct {
		Sealed bool        `json:"sealed"`
		Jobs   []receiptID `json:"jobs"`
	}{true, jobs})
	if w := call("one", receiptBatchPath, body); w.Code != 400 {
		t.Fatalf("oversized batch: %d", w.Code)
	}
	h.Sealed = false
	if w := call("one", receiptPath, vectors.Put); w.Code != 400 {
		t.Fatalf("plain put: %d", w.Code)
	}
	if w := call("one", receiptBatchPath, vectors.Get); w.Code != 400 {
		t.Fatalf("plain batch: %d", w.Code)
	}
}
