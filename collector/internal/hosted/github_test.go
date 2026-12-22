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

func TestGitHubHistoryFollowsOnlyThisRepository(t *testing.T) {
	const first = "/repos/example/project/actions/runs?per_page=100"
	const second = "/repositories/1/actions/runs?cursor=A%2BB&per_page=100"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer reader" || r.Method != "GET" {
			t.Error("history requested without reader access")
		}
		switch r.URL.RequestURI() {
		case first:
			w.Header().Set("Link", `<http://`+r.Host+second+`>; rel="next", <http://`+r.Host+`/unused>; rel="last"`)
			// A list can exceed the size of one run even when all the
			// fields we need are small.
			fmt.Fprintf(w, `{"workflow_runs":[{"id":8,"run_attempt":2,"head_sha":"abc","head_branch":"topic","ignored":"%s"}]}`, strings.Repeat("x", 2<<20))
		case second:
			fmt.Fprint(w, `{"workflow_runs":[{"id":7,"run_attempt":1,"head_sha":"def","name":"Build"}]}`)
		default:
			t.Errorf("unexpected history request: %s", r.URL.RequestURI())
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	g := &githubClient{api: server.URL, client: server.Client()}
	page, err := g.History(t.Context(), "example/project", "1", "reader", "")
	if err != nil || len(page.Runs) != 1 || page.Runs[0].Attempt != 2 || page.Runs[0].Branch == nil || *page.Runs[0].Branch != "topic" || page.Next != server.URL+second {
		t.Fatalf("first page %+v: %v", page, err)
	}
	page, err = g.History(t.Context(), "example/project", "1", "reader", page.Next)
	if err != nil || len(page.Runs) != 1 || page.Runs[0].ID != 7 || page.Runs[0].Name == nil || *page.Runs[0].Name != "Build" || page.Next != "" {
		t.Fatalf("second page %+v: %v", page, err)
	}
	for _, cursor := range []string{
		server.URL + "/repositories/2/actions/runs?page=2",
		server.URL + "/repos/example/other/actions/runs?page=2",
		server.URL + "/repos/example/project/issues?page=2",
		strings.Replace(server.URL, "http://", "http://other@", 1) + second,
		strings.Replace(server.URL, "http://", "https://", 1) + second,
	} {
		if _, err := g.History(t.Context(), "example/project", "1", "reader", cursor); !errors.Is(err, errDenied) {
			t.Fatalf("accepted an unrelated continuation: %v", err)
		}
	}
}

func TestWorkflowRunsAnchorsAtThePageInsteadOfToday(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer reader" ||
			r.URL.Path != "/repos/example/project/actions/workflows/42/runs" ||
			q.Get("created") != "<=2026-01-02T03:04:05Z" || q.Get("per_page") != "40" ||
			q.Get("exclude_pull_requests") != "true" {
			t.Errorf("unexpected workflow request: %s", r.URL)
		}
		fmt.Fprint(w, `{"workflow_runs":[{"id":8,"workflow_id":42,"run_attempt":2,"head_sha":"abc","head_branch":"topic"}]}`)
	}))
	defer server.Close()
	g := &githubClient{api: server.URL, client: server.Client()}
	rows, err := g.WorkflowRuns(t.Context(), "example/project", "reader", 42, at.Unix())
	if err != nil || len(rows) != 1 || rows[0].WorkflowID != 42 || rows[0].Branch == nil || *rows[0].Branch != "topic" {
		t.Fatalf("workflow runs %+v: %v", rows, err)
	}
}

func TestGitHubHistoryRejectsMissingOrTruncatedRuns(t *testing.T) {
	for _, body := range []string{`{}`, `{"workflow_runs":null}`, `{"workflow_runs":[`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, body)
		}))
		g := &githubClient{api: server.URL, client: server.Client()}
		_, err := g.History(t.Context(), "example/project", "1", "reader", "")
		server.Close()
		if err == nil {
			t.Fatalf("accepted incomplete history: %s", body)
		}
	}
	const prefix = `{"workflow_runs":[]}`
	var page githubHistory
	if err := githubJSON(strings.NewReader(prefix+"x"), &page, int64(len(prefix))); err == nil {
		t.Fatal("accepted an oversized body with a valid prefix")
	}
}

func TestInstallationServiceFailure(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/app/installations/3/access_tokens", "/repos/example/project"} {
		for _, tc := range []struct {
			code int
			want error
		}{{503, errGitHubTransient}, {403, errGitHubQuota}, {404, errDenied}} {
			t.Run(fmt.Sprintf("%s/%d", path, tc.code), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == path {
						w.Header().Set("X-RateLimit-Remaining", "0")
						w.WriteHeader(tc.code)
						return
					}
					fmt.Fprint(w, `{"id":3,"token":"installation-token"}`)
				}))
				defer server.Close()
				g := githubClient{appID: "123", key: key, api: server.URL, client: server.Client()}
				if _, _, err := g.Installation(t.Context(), "example/project", "1"); !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
			})
		}
	}
}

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
