package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"
)

type badgeKeyTransport struct{ body string }

func (t badgeKeyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://www.googleapis.com/oauth2/v3/certs" {
		return nil, errors.New("unexpected URL")
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": []string{"max-age=3600"}}, Body: io.NopCloser(strings.NewReader(t.body)), Request: r}, nil
}

func TestBadgeServiceVerifier(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "good", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	if err != nil {
		t.Fatal(err)
	}
	validator, err := idtoken.NewValidator(t.Context(), option.WithHTTPClient(&http.Client{Transport: badgeKeyTransport{string(keys)}}))
	if err != nil {
		t.Fatal(err)
	}
	v := NewBadgeServiceVerifier("project-test")
	v.validate = validator.Validate
	now := time.Now().Unix()
	claims := func() map[string]any {
		return map[string]any{"iss": "https://accounts.google.com", "aud": badgeServiceAudience, "email": "stoop-metrics-reports-run@project-test.iam.gserviceaccount.com", "email_verified": true, "iat": now - 1, "exp": now + 300}
	}
	header := func() map[string]any { return map[string]any{"alg": "RS256", "kid": "good"} }
	if err := v.Verify(t.Context(), sign(t, key, header(), claims())); err != nil {
		t.Fatalf("valid token: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any, map[string]any)
	}{
		{"identity", func(_ map[string]any, c map[string]any) { c["email"] = "other@project-test.iam.gserviceaccount.com" }},
		{"project", func(_ map[string]any, c map[string]any) {
			c["email"] = "stoop-metrics-reports-run@other.iam.gserviceaccount.com"
		}},
		{"unverified", func(_ map[string]any, c map[string]any) { c["email_verified"] = false }},
		{"audience", func(_ map[string]any, c map[string]any) { c["aud"] = "https://metrics.stoop.build/" }},
		{"issuer", func(_ map[string]any, c map[string]any) { c["iss"] = "accounts.google.com" }},
		{"algorithm", func(h map[string]any, _ map[string]any) { h["alg"] = "ES256" }},
		{"expired", func(_ map[string]any, c map[string]any) { c["exp"] = now - 1 }},
		{"future issue", func(_ map[string]any, c map[string]any) { c["iat"] = now + 120 }},
		{"not before", func(_ map[string]any, c map[string]any) { c["nbf"] = now + 120 }},
		{"missing verification", func(_ map[string]any, c map[string]any) { delete(c, "email_verified") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, c := header(), claims()
			tc.edit(h, c)
			if err := v.Verify(t.Context(), sign(t, key, h, c)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted token: %v", err)
			}
		})
	}
	if err := v.Verify(context.Background(), sign(t, other, header(), claims())); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted bad signature: %v", err)
	}
}
