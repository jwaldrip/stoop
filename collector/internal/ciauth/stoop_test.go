package ciauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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
