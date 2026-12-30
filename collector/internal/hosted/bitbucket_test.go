package hosted

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

const (
	bbWorkspace = "55555555-5555-4555-8555-555555555555"
	bbRepo      = "66666666-6666-4666-8666-666666666666"
	bbTenant    = "bitbucket:" + bbWorkspace + ":" + bbRepo
	bbReport    = "/-/bitbucket/" + bbWorkspace + "/" + bbRepo
	bbSource    = "bitbucket.org/{" + bbWorkspace + "}/{" + bbRepo + "}"
)

// fakeBitbucket holds one repository, acme/app. readers maps a live token to
// whether it may read it.
type fakeBitbucket struct {
	mu      sync.Mutex
	readers map[string]bool
}

func (f *fakeBitbucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/site/oauth2/access_token" {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "consumer" || secret != "consumer-secret" || r.PostFormValue("redirect_uri") != "https://reports.stoop.build/auth/bitbucket/callback" {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": r.PostFormValue("code"), "token_type": "bearer", "expires_in": 3600})
		return
	}
	member, live := f.readers[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if !live {
		w.WriteHeader(401)
		return
	}
	byID := "/repositories/{" + bbWorkspace + "}/{" + bbRepo + "}"
	if !member || (r.URL.Path != byID && r.URL.Path != "/repositories/acme/app") {
		w.WriteHeader(404)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"uuid": "{" + bbRepo + "}", "full_name": "acme/app",
		"created_on": time.Now().Add(-time.Hour).Format(time.RFC3339), "workspace": map[string]string{"uuid": "{" + bbWorkspace + "}"},
	})
}

// newBitbucketFixture adds Bitbucket, with sign-in, to the provider fixture.
func newBitbucketFixture(t *testing.T) (*projectFixture, *fakeBitbucket) {
	t.Helper()
	f := newProjectFixture(t)
	fake := &fakeBitbucket{readers: map[string]bool{"member": true, "stranger": false}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	p := f.h.providers
	p.Bitbucket, p.BitbucketClientID = true, "consumer"
	p.Projects[bbTenant] = true
	client := newBitbucket("consumer", "consumer-secret")
	client.api, client.site = server.URL, server.URL
	p.bitbucket = client
	f.jobs["bitbucket"] = ciauth.Identity{Provider: ciauth.Bitbucket, Tenant: bbTenant, Source: bbSource, RunID: "run", JobID: "step", SHA: strings.Repeat("c", 40), Ref: "main", Trusted: true}
	return f, fake
}

func (f *projectFixture) bitbucketSignIn(token, report string) *http.Cookie {
	f.t.Helper()
	login := f.get("/auth/bitbucket/login?return="+url.QueryEscape(report), nil)
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 302 || location.Host != "bitbucket.org" || location.Path != "/site/oauth2/authorize" || location.Query().Get("client_id") != "consumer" {
		f.t.Fatalf("login: %d %s", login.Code, location)
	}
	done := f.get("/auth/bitbucket/callback?code="+token+"&state="+url.QueryEscape(location.Query().Get("state")), login.Result().Cookies()[0])
	cookies := done.Result().Cookies()
	if done.Code != 302 || done.Header().Get("Location") != report || len(cookies) == 0 {
		f.t.Fatalf("callback: %d", done.Code)
	}
	return cookies[len(cookies)-1]
}

func TestBitbucketPrivateReportFollowsRepositoryAccess(t *testing.T) {
	f, fake := newBitbucketFixture(t)
	f.published("bitbucket", jobBody("private", 1, 4, 1), bbReport)

	anonymous := f.get(bbReport, nil)
	if anonymous.Code != 404 || !strings.Contains(anonymous.Body.String(), "/auth/bitbucket/login?") || strings.Contains(anonymous.Body.String(), "github") {
		t.Fatalf("anonymous: %d %s", anonymous.Code, anonymous.Body)
	}
	member := f.bitbucketSignIn("member", bbReport)
	page := f.get(bbReport, member)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "bitbucket.org/acme/app") {
		t.Fatalf("member: %d %s", page.Code, page.Body)
	}
	if runs := f.runs(bbReport, member); len(runs) != 1 || runs[0].Totals.Commands != 4 || runs[0].SHA != strings.Repeat("c", 40) {
		t.Fatalf("runs: %+v", runs)
	}

	// Without access, a report and no report look the same.
	missing := strings.Replace(bbReport, bbRepo, "77777777-7777-4777-8777-777777777777", 1)
	stranger := f.bitbucketSignIn("stranger", bbReport)
	for _, c := range []*http.Cookie{stranger, member} {
		absent := f.get(missing+"/data.json", c)
		if absent.Code != 404 {
			t.Fatalf("missing: %d", absent.Code)
		}
	}
	denied := f.get(bbReport, stranger)
	if denied.Code != 404 || strings.Contains(denied.Body.String(), "acme") {
		t.Fatalf("stranger: %d %s", denied.Code, denied.Body)
	}

	// Removed access and a dead token both take effect on the next request.
	fake.mu.Lock()
	fake.readers["member"] = false
	fake.mu.Unlock()
	if w := f.get(bbReport+"/data.json", member); w.Code != 404 {
		t.Fatalf("removed member: %d", w.Code)
	}
	fake.mu.Lock()
	delete(fake.readers, "member")
	fake.mu.Unlock()
	w := f.get(bbReport, member)
	if cookies := w.Result().Cookies(); w.Code != 404 || len(cookies) == 0 || cookies[0].MaxAge >= 0 {
		t.Fatalf("dead token: %d", w.Code)
	}
}

func TestBitbucketPublicReportNeedsAnyoneToRead(t *testing.T) {
	f, _ := newBitbucketFixture(t)
	if w := f.publish("bitbucket", jobBody("public", 1, 1, 0)); w.Code != 403 || !strings.Contains(w.Body.String(), "visibility") {
		t.Fatalf("unreadable source: %d %s", w.Code, w.Body)
	}
	f.public[bbSource] = true
	claimed := f.jobs["bitbucket"]
	claimed.Visibility = "private"
	f.jobs["claimed"] = claimed
	if w := f.publish("claimed", jobBody("public", 1, 1, 0)); w.Code != 403 || !strings.Contains(w.Body.String(), "visibility") {
		t.Fatalf("claimed private: %d %s", w.Code, w.Body)
	}
	f.published("bitbucket", jobBody("public", 1, 3, 0), bbReport)
	if runs := f.runs(bbReport, nil); len(runs) != 1 || runs[0].Totals.Commands != 3 {
		t.Fatalf("public runs: %+v", runs)
	}
	f.public[bbSource] = false
	if w := f.get(bbReport+"/data.json", nil); w.Code != 401 {
		t.Fatalf("made private: %d", w.Code)
	}
}

func TestBitbucketSignInIsOffWithoutAConsumer(t *testing.T) {
	f, _ := newBitbucketFixture(t)
	f.h.providers.BitbucketClientID = ""
	if w := f.publish("bitbucket", jobBody("private", 1, 1, 0)); w.Code != 403 || !strings.Contains(w.Body.String(), "source") {
		t.Fatalf("private report with no way to read it: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{"/auth/bitbucket/login?return=" + url.QueryEscape(bbReport), "/auth/bitbucket/callback?code=member&state=x"} {
		if w := f.get(path, nil); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := f.get(bbReport, nil); w.Code != 404 || strings.Contains(w.Body.String(), "auth/") {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
}

func TestCircleCIReportOnBitbucketSource(t *testing.T) {
	f, _ := newBitbucketFixture(t)
	const tenant = "circleci:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222:bitbucket.org~acme~app"
	const report = "/-/circleci/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/bitbucket.org/acme/app"
	f.h.providers.Projects[tenant] = true
	f.jobs["circle-bitbucket"] = ciauth.Identity{Provider: ciauth.CircleCI, Tenant: tenant, Source: "bitbucket.org/acme/app", RunID: "pipeline", JobID: "build", Trusted: true}
	f.published("circle-bitbucket", jobBody("private", 1, 2, 0), report)
	if page := f.get(report, nil); !strings.Contains(page.Body.String(), "/auth/bitbucket/login?") {
		t.Fatalf("no Bitbucket sign-in: %d %s", page.Code, page.Body)
	}
	member := f.bitbucketSignIn("member", report)
	if runs := f.runs(report, member); len(runs) != 1 || runs[0].Totals.Commands != 2 {
		t.Fatalf("runs: %+v", runs)
	}
	if w := f.get(report+"/data.json", f.bitbucketSignIn("stranger", report)); w.Code != 404 {
		t.Fatalf("stranger: %d", w.Code)
	}
}
