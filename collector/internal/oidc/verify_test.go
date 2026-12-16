package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sign(t *testing.T, key *rsa.PrivateKey, header, claims any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	data := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(data))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return data + "." + enc.EncodeToString(sig)
}

func TestVerifyClaimsAndSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int64
	var down atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "good", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	defer server.Close()
	v := newVerifier("https://metrics.stoop.build", server.URL, server.Client(), func() time.Time { return now })
	base := func() map[string]any {
		return map[string]any{"iss": issuer, "aud": "https://metrics.stoop.build", "repository": "Example/Repo", "repository_id": "1296269", "repository_owner_id": "42", "check_run_id": "123", "workflow_ref": "ci", "job_workflow_ref": "proof", "ref": "refs/heads/main", "event_name": "push", "exp": now.Unix() + 600, "nbf": now.Unix() - 1, "iat": now.Unix() - 1}
	}
	header := func() map[string]any { return map[string]any{"alg": "RS256", "kid": "good"} }
	good := sign(t, key, header(), base())
	subject, err := v.Verify(t.Context(), good)
	if err != nil || subject != (Identity{Repository: "Example/Repo", RepositoryID: "1296269", OwnerID: "42", CheckRunID: "123", WorkflowRef: "ci", JobWorkflowRef: "proof", Ref: "refs/heads/main", EventName: "push", ExpiresAt: now.Unix() + 600}) {
		t.Fatalf("subject=%+v err=%v", subject, err)
	}
	direct := base()
	delete(direct, "job_workflow_ref")
	direct["workflow_ref"] = "jwaldrip/stoop/.github/workflows/ci.yml@refs/heads/main"
	direct["run_id"], direct["run_attempt"], direct["workflow_sha"], direct["sha"], direct["actor"] = "1234", "2", "workflowsha", "commitsha", "runner"
	directSubject, err := v.Verify(t.Context(), sign(t, key, header(), direct))
	if err != nil || directSubject.WorkflowRef != direct["workflow_ref"] || directSubject.JobWorkflowRef != "" || directSubject.Ref != "refs/heads/main" || directSubject.EventName != "push" || directSubject.RunID != "1234" || directSubject.RunAttempt != "2" || directSubject.WorkflowSHA != "workflowsha" || directSubject.SHA != "commitsha" || directSubject.Actor != "runner" {
		t.Fatalf("direct workflow claims=%+v err=%v", directSubject, err)
	}
	withVisibility := base()
	withVisibility["repository_visibility"] = "private"
	visible, err := v.Verify(t.Context(), sign(t, key, header(), withVisibility))
	if err != nil || visible.Visibility != "private" {
		t.Fatalf("visibility=%q err=%v", visible.Visibility, err)
	}
	cases := []struct {
		name   string
		mutate func(map[string]any, map[string]any)
	}{
		{"none", func(h, c map[string]any) { h["alg"] = "none" }},
		{"HS256", func(h, c map[string]any) { h["alg"] = "HS256" }},
		{"RS512", func(h, c map[string]any) { h["alg"] = "RS512" }},
		{"issuer", func(h, c map[string]any) { c["iss"] = "https://invalid.example" }},
		{"audience", func(h, c map[string]any) { c["aud"] = "wrong" }},
		{"aud-array", func(h, c map[string]any) { c["aud"] = []string{"https://metrics.stoop.build"} }},
		{"exp", func(h, c map[string]any) { c["exp"] = now.Unix() - 61 }},
		{"nbf", func(h, c map[string]any) { c["nbf"] = now.Unix() + 61 }},
		{"iat", func(h, c map[string]any) { c["iat"] = now.Unix() + 61 }},
		{"missing-exp", func(h, c map[string]any) { delete(c, "exp") }},
		{"missing-nbf", func(h, c map[string]any) { delete(c, "nbf") }},
		{"missing-iat", func(h, c map[string]any) { delete(c, "iat") }},
		{"null-time", func(h, c map[string]any) { c["iat"] = nil }},
		{"three-parts", func(h, c map[string]any) { c["repository"] = "a/b/c" }},
		{"dot", func(h, c map[string]any) { c["repository"] = "../repo" }},
		{"missing-repo-id", func(h, c map[string]any) { delete(c, "repository_id") }},
		{"numeric-repo-id", func(h, c map[string]any) { c["repository_id"] = 123 }},
		{"zero-owner-id", func(h, c map[string]any) { c["repository_owner_id"] = "0" }},
		{"bad-check-id", func(h, c map[string]any) { c["check_run_id"] = "01" }},
		{"invalid-workflow-ref", func(h, c map[string]any) { c["workflow_ref"] = 1 }},
		{"invalid-job-workflow-ref", func(h, c map[string]any) { c["job_workflow_ref"] = nil }},
		{"invalid-ref", func(h, c map[string]any) { c["ref"] = "" }},
		{"invalid-event", func(h, c map[string]any) { c["event_name"] = 1 }},
		{"invalid-visibility", func(h, c map[string]any) { c["repository_visibility"] = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, c := header(), base()
			tc.mutate(h, c)
			if _, err := v.Verify(t.Context(), sign(t, key, h, c)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), sign(t, other, header(), base())); !errors.Is(err, ErrInvalid) {
		t.Fatalf("signature=%v", err)
	}
	if _, err := v.Verify(t.Context(), strings.Repeat("x", 8193)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("size=%v", err)
	}
	now = now.Add(61 * time.Second)
	unknown := header()
	unknown["kid"] = "missing"
	if _, err := v.Verify(t.Context(), sign(t, key, unknown, base())); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown=%v", err)
	}
	for i := range 30 {
		unknown["kid"] = fmt.Sprintf("missing-%d", i)
		if _, err := v.Verify(t.Context(), sign(t, key, unknown, base())); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("fetches=%d", calls.Load())
	}
	now = now.Add(61 * time.Second)
	down.Store(true)
	unknown["kid"] = "unknown-after-outage"
	if _, err := v.Verify(t.Context(), sign(t, key, unknown, base())); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("outage=%v", err)
	}
}

func TestDuplicateFieldsAndRedirectRejected(t *testing.T) {
	if _, err := object([]byte(`{"alg":"RS256","alg":"none"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate=%v", err)
	}
	var target atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			target.Add(1)
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer server.Close()
	v := newVerifier("x", server.URL, server.Client(), time.Now)
	if _, err := v.key(t.Context(), "unknown"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("redirect=%v", err)
	}
	if target.Load() != 0 {
		t.Fatal("followed redirect")
	}
}

func TestCachedKeyDoesNotWaitForUnknownKeyRefresh(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 2 {
			close(started)
			<-release
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "good", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	defer server.Close()
	v := newVerifier("aud", server.URL, server.Client(), func() time.Time { return now })
	if _, err := v.key(t.Context(), "good"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Second)
	result := make(chan error, 1)
	go func() { _, err := v.key(context.Background(), "missing"); result <- err }()
	<-started
	warm := make(chan error, 1)
	go func() { _, err := v.key(context.Background(), "good"); warm <- err }()
	select {
	case err := <-warm:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cached key waited on refresh")
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestCanceledCallerDoesNotPoisonSharedRefresh(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "good", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	defer server.Close()
	v := newVerifier("aud", server.URL, server.Client(), time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := v.key(ctx, "good"); first <- err }()
	<-started
	cancel()
	if err := <-first; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancel=%v", err)
	}
	second := make(chan error, 1)
	go func() { _, err := v.key(context.Background(), "good"); second <- err }()
	close(release)
	if err := <-second; err != nil {
		t.Fatalf("shared refresh=%v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("fetches=%d", calls.Load())
	}
}
