package hosted

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGitHubInstallationAndNoRedirect(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	a, err := NewGitHub("123", "client", "secret", keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	g := a.(*githubClient)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/repos/example/project/installation":
			parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
			if len(parts) != 3 {
				t.Error("malformed JWT")
				w.WriteHeader(401)
				return
			}
			header, e := base64.RawURLEncoding.DecodeString(parts[0])
			if e != nil || !json.Valid(header) {
				t.Error("invalid JWT header")
			}
			signature, e := base64.RawURLEncoding.DecodeString(parts[2])
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if e != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
				t.Error("invalid JWT signature")
			}
			fmt.Fprint(w, `{"id":3}`)
		case "/app/installations/3/access_tokens":
			if r.Method != "POST" {
				t.Error("method")
			}
			var body struct {
				RepositoryIDs []int64           `json:"repository_ids"`
				Permissions   map[string]string `json:"permissions"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.RepositoryIDs) != 1 || body.RepositoryIDs[0] != 1 || len(body.Permissions) != 2 || body.Permissions["actions"] != "read" || body.Permissions["metadata"] != "read" {
				t.Error("installation token scope")
			}
			fmt.Fprint(w, `{"token":"installation-token"}`)
		case "/repos/example/project":
			if r.Header.Get("Authorization") != "Bearer installation-token" {
				t.Error("missing installation authorization")
			}
			fmt.Fprint(w, `{"id":1,"visibility":"public","default_branch":"main","owner":{"id":2}}`)
		case "/unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
		case "/limited":
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
		case "/reserve":
			w.Header().Set("X-RateLimit-Remaining", "10")
			fmt.Fprint(w, `{"id":123}`)
		default:
			http.Redirect(w, r, "/redirected", http.StatusFound)
		}
	}))
	defer server.Close()
	g.api = server.URL
	g.client = server.Client()
	g.client.Timeout = time.Second
	g.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	token, repo, err := g.Installation(t.Context(), "example/project", "1")
	if err != nil || token != "3:installation-token" || repo.ID != 1 || calls != 3 {
		t.Fatalf("installation %q %+v %v calls=%d", token, repo, err, calls)
	}
	if err = g.call(t.Context(), "GET", server.URL+"/redirect", "token", nil, nil); err == nil {
		t.Fatal("redirect followed")
	}
	if err = g.call(t.Context(), "GET", server.URL+"/unavailable", "token", nil, nil); !errors.Is(err, errGitHubTransient) {
		t.Fatalf("server failure classification: %v", err)
	}
	if err = g.call(t.Context(), "GET", server.URL+"/denied", "token", nil, nil); !errors.Is(err, errDenied) {
		t.Fatalf("permission failure classification: %v", err)
	}
	if err = g.call(t.Context(), "GET", server.URL+"/limited", "token", nil, nil); !errors.Is(err, errGitHubQuota) {
		t.Fatalf("quota refusal: %v", err)
	}
	var run githubRun
	if err = g.call(t.Context(), "GET", server.URL+"/reserve", "token", nil, &run); err != nil || run.ID != 123 {
		t.Fatalf("successful low-quota read: %d, %v", run.ID, err)
	}
}
