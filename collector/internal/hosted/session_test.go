package hosted

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSessionCipherAndExpiry(t *testing.T) {
	s, err := newSessions(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	valid := sessionData{Kind: "session", UserID: 5, Token: "private-token", Expiry: time.Now().Add(time.Hour).Unix()}
	value, err := s.seal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(value, valid.Token) {
		t.Fatal("plaintext cookie")
	}
	read := func(v string) error {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: "__session", Value: v})
		_, e := s.read(r, "session")
		return e
	}
	if read(value) != nil {
		t.Fatal("valid cookie refused")
	}
	if read(value+"a") == nil {
		t.Fatal("tampered cookie accepted")
	}
	other, _ := newSessions(bytes.Repeat([]byte{5}, 32))
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "__session", Value: value})
	if _, err = other.read(r, "session"); err == nil {
		t.Fatal("wrong key accepted")
	}
	valid.Expiry = time.Now().Add(-time.Second).Unix()
	expired, _ := s.seal(valid)
	if read(expired) == nil {
		t.Fatal("expired cookie accepted")
	}
}

func TestOAuthFlowAndLogout(t *testing.T) {
	h, _, _, _ := fixture(t)
	if w := request(h, "GET", "/auth/login?return=https://example.com", nil, nil); w.Code != 400 {
		t.Fatal("open redirect accepted")
	}
	for _, bad := range []string{"//example.com/x", "/github/example/project", "/example/project/data.json", "/example/../project"} {
		value, err := h.Sessions.seal(sessionData{Kind: "state", Nonce: "state", Return: bad, Expiry: time.Now().Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		w := request(h, "GET", "/auth/callback?state=state&code=test", nil, &http.Cookie{Name: "__session", Value: value})
		if w.Code != http.StatusBadRequest {
			t.Fatalf("callback accepted return %q: %d", bad, w.Code)
		}
	}
	login := request(h, "GET", "/auth/login?return=%2Fexample%2Fproject", nil, nil)
	if login.Code != 302 {
		t.Fatal(login.Code)
	}
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Name != "__session" {
		t.Fatal("cookie flags")
	}
	state := location.Query().Get("state")
	if w := request(h, "GET", "/auth/callback?state=incorrect&code=test", nil, cookies[0]); w.Code != 400 {
		t.Fatal("incorrect state accepted")
	}
	callback := "/auth/callback?state=" + url.QueryEscape(state) + "&code=test"
	// A new process has the same key and durable state, but no process memory.
	restarted := &Handler{PublishAccepted: h.PublishAccepted, ViewsAccepted: h.ViewsAccepted, Store: h.Store, GitHub: h.GitHub, ClientID: h.ClientID, Owners: h.Owners, Repositories: h.Repositories}
	restarted.Sessions, err = newSessions(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	result := request(restarted, "GET", callback, nil, cookies[0])
	if result.Code != 302 || result.Header().Get("Location") != "/example/project" {
		t.Fatalf("callback %d", result.Code)
	}
	if again := request(restarted, "GET", callback, nil, cookies[0]); again.Code != 400 {
		t.Fatal("state replay accepted")
	}
	if w := request(h, "GET", "/auth/logout", nil, nil); w.Code != 404 {
		t.Fatal("GET logout accepted")
	}
	r := httptest.NewRequest("POST", "/auth/logout", nil)
	r.Header.Set("Origin", "https://other.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("cross origin logout")
	}
	r = httptest.NewRequest("POST", "/auth/logout", nil)
	r.Header.Set("Origin", "https://reports.stoop.build")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 303 || len(w.Result().Cookies()) == 0 {
		t.Fatal("logout failed")
	}
}
