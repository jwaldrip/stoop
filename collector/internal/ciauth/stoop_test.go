package ciauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A denied signing key is refused even while its published copy is cached, and
// without asking for the key set.
func TestADeniedStoopKeyIsRefused(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "AAAAAAAAAAAAAAAAAAAAAA"
	sign := func() string {
		enc := base64.RawURLEncoding
		now := time.Now().Unix()
		head, err := json.Marshal(map[string]any{"alg": "RS256", "kid": kid})
		if err != nil {
			t.Fatal(err)
		}
		claims, err := json.Marshal(map[string]any{
			"iss": stoopIssuer, "aud": "https://passes.invalid", "sub": "project token", "iat": now, "exp": now + 300,
			"provider": "github", "tenant": "42", "source": "github.com/acme/app", "visibility": "private",
			"owner_id": "7", "run_id": "11111111-1111-4111-8111-111111111111",
		})
		if err != nil {
			t.Fatal(err)
		}
		message := enc.EncodeToString(head) + "." + enc.EncodeToString(claims)
		sum := sha256.Sum256([]byte(message))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return message + "." + enc.EncodeToString(sig)
	}
	for _, denied := range [][]string{nil, {kid}} {
		v, err := New(Config{Audience: "https://passes.invalid", Stoop: true, StoopDeniedKeys: denied}, oidc.New("https://passes.invalid"))
		if err != nil {
			t.Fatal(err)
		}
		v.client.Transport = transport(func(*http.Request) (*http.Response, error) {
			t.Fatal("fetched a key set")
			return nil, nil
		})
		v.caches[stoopIssuer] = &keyCache{keys: map[string]*rsa.PublicKey{kid: &key.PublicKey}, expires: time.Now().Add(time.Hour)}
		if _, err := v.Verify(context.Background(), sign()); (err == nil) != (denied == nil) {
			t.Fatalf("denied %v: %v", denied, err)
		}
	}
	if _, err := New(Config{Audience: "https://passes.invalid", Stoop: true, StoopDeniedKeys: []string{"mistyped"}}, oidc.New("https://passes.invalid")); err == nil {
		t.Error("a key ID the issuer cannot publish was accepted")
	}
	if c, err := ParseProviders(`{"stoop":{"denied_keys":["`+kid+`"]}}`, "https://passes.invalid"); err != nil || !c.Stoop || len(c.StoopDeniedKeys) != 1 {
		t.Errorf("denied keys not read: %+v %v", c, err)
	}
}

// Withdrawing Stoop's signing key has to take effect in minutes, and no one
// may name Stoop's issuer as their own.
func TestAWithdrawnStoopKeyIsSoonRefused(t *testing.T) {
	if _, err := New(Config{Audience: "https://passes.invalid", GitLab: []string{stoopIssuer}}, oidc.New("https://passes.invalid")); err == nil {
		t.Error("Stoop's issuer was accepted as a GitLab instance")
	}
	v, err := New(Config{Audience: "https://passes.invalid", Stoop: true}, oidc.New("https://passes.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	published := "first"
	v.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		body := any(map[string]any{"issuer": stoopIssuer, "jwks_uri": stoopIssuer + "/.well-known/jwks.json"})
		if strings.HasSuffix(r.URL.Path, "jwks.json") {
			body = map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": published, "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes())}}}
		}
		data, err := json.Marshal(body)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data)))}, err
	})
	now := time.Now()
	v.now = func() time.Time { return now }
	if _, err := v.key(context.Background(), stoopIssuer, "first"); err != nil {
		t.Fatal(err)
	}
	published = "second"
	now = now.Add(stoopKeyCache - time.Second)
	if _, err := v.key(context.Background(), stoopIssuer, "first"); err != nil {
		t.Fatal("refetched within the cache time")
	}
	now = now.Add(2 * time.Second)
	if _, err := v.key(context.Background(), stoopIssuer, "first"); err == nil {
		t.Fatal("a withdrawn key still verifies")
	}
}
