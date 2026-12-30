package hosted

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGitLabAccessIsReadFromMembership(t *testing.T) {
	level, state, visibility := 30, "active", "private"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed := r.Header.Get("Authorization") == "Bearer access"
		switch r.URL.EscapedPath() {
		case "/api/v4/projects/group%2Fapp", "/api/v4/projects/77":
			if !signed && visibility != "public" {
				fail(w, 404)
				return
			}
			writeJSON(w, 200, map[string]any{"id": 77, "visibility": visibility, "path_with_namespace": "group/app", "namespace": map[string]any{"id": 3}})
		case "/api/v4/projects/77/members/all/5":
			if level == 0 {
				fail(w, 404)
				return
			}
			writeJSON(w, 200, map[string]any{"access_level": level, "state": state})
		default:
			fail(w, 404)
		}
	}))
	defer server.Close()
	client := newGitLab()
	client.origin = func(string) string { return server.URL }
	host := gitlabCodeHost{client, "gitlab.example.com", "client"}
	for _, want := range []struct {
		level          int
		state          string
		push, maintain bool
	}{{20, "active", false, false}, {30, "active", true, false}, {40, "active", true, true}, {40, "awaiting", false, false}, {0, "", false, false}} {
		level, state = want.level, want.state
		got, err := host.repository(context.Background(), "access", "5", "group/app")
		if err != nil {
			t.Fatal(err)
		}
		// The tenant and source are GitLab CI's own.
		if got.Tenant != "gitlab:gitlab.example.com:77" || got.Source != "gitlab.example.com/group/app" || got.OwnerID != "3" || got.Push != want.push || got.Maintain != want.maintain {
			t.Fatalf("%+v: %+v", want, got)
		}
	}
	stored := projectToken{Tenant: "gitlab:gitlab.example.com:77", Source: "gitlab.example.com/group/app"}
	for now, want := range map[string]bool{"private": false, "internal": false, "public": true} {
		visibility = now
		got, err := host.project(context.Background(), nil, stored)
		if now != "public" {
			if !errors.Is(err, errDenied) {
				t.Errorf("%s must fail closed: %v", now, err)
			}
		} else if err != nil || got != want {
			t.Errorf("%s: %v %v", now, got, err)
		}
	}
}

// Bitbucket answers the same for a private repository and a deleted one.
func TestBitbucketProjectTokensNeedAPublicRepository(t *testing.T) {
	for public, want := range map[bool]error{true: nil, false: errDenied} {
		check := func(context.Context, string, string) (bool, error) { return public, nil }
		if _, err := (bitbucketCodeHost{}).project(context.Background(), check, projectToken{}); !errors.Is(err, want) {
			t.Errorf("public %v: %v", public, err)
		}
	}
}

func TestBitbucketAccessCountsOnlyThisRepository(t *testing.T) {
	const workspace, repository, other = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"
	permission, named := "write", repository
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/site/oauth2/access_token":
			writeJSON(w, 200, map[string]any{"access_token": "access", "refresh_token": "refresh", "expires_in": 7200, "token_type": "bearer"})
		case r.URL.Path == "/user":
			writeJSON(w, 200, map[string]any{"uuid": "{person}", "display_name": "A Person"})
		case r.URL.Path == "/repositories/space/app":
			writeJSON(w, 200, map[string]any{"uuid": "{" + repository + "}", "full_name": "space/app", "is_private": true, "workspace": map[string]any{"uuid": "{" + workspace + "}"}})
		case r.URL.Path == "/user/workspaces/{"+workspace+"}/permissions/repositories" && strings.Contains(r.URL.Query().Get("q"), repository):
			writeJSON(w, 200, map[string]any{"values": []any{map[string]any{"permission": permission, "repository": map[string]any{"uuid": "{" + named + "}"}}}})
		default:
			fail(w, 404)
		}
	}))
	defer server.Close()
	client := newBitbucket("id", "secret")
	client.api, client.site = server.URL, server.URL
	host := bitbucketCodeHost{client}
	// The approval page names the account.
	if signed, err := host.grant(context.Background(), "code", ""); err != nil || signed.name != "A Person" || signed.user != "{person}" {
		t.Fatal(signed, err)
	}
	for _, want := range []struct {
		permission, named string
		push, maintain    bool
	}{{"read", repository, false, false}, {"write", repository, true, false}, {"admin", repository, true, true}, {"admin", other, false, false}} {
		permission, named = want.permission, want.named
		got, err := host.repository(context.Background(), "access", "", "space/app")
		if err != nil {
			t.Fatal(err)
		}
		if got.Tenant != "bitbucket:"+workspace+":"+repository || got.Visibility != "private" || got.OwnerID != workspace || got.Push != want.push || got.Maintain != want.maintain {
			t.Fatalf("%+v: %+v", want, got)
		}
	}
}

func TestFirestoreNeverHoldsMoreThanTheCap(t *testing.T) {
	docs, ctx := NewDocuments(hostedDatabase(t)), context.Background()
	tenant, err := randomValue(12)
	if err != nil {
		t.Fatal(err)
	}
	var made sync.WaitGroup
	var created, full atomic.Int64
	for n := range 12 {
		made.Add(1)
		go func() {
			defer made.Done()
			id := fmt.Sprintf("%s-%d", tenant, n)
			err := docs.createCapped(ctx, tokenDocs, "tenant", tenant, 3, id, projectToken{Key: id, Tenant: tenant})
			switch {
			case err == nil:
				created.Add(1)
			case errors.Is(err, errFull):
				full.Add(1)
			}
		}()
	}
	made.Wait()
	held := 0
	if err := docs.find(ctx, tokenDocs, "tenant", tenant, func(func(any) error) error { held++; return nil }); err != nil {
		t.Fatal(err)
	}
	// A contended transaction may give up, but none may exceed the cap.
	if held > 3 || int64(held) != created.Load() || held == 0 {
		t.Fatalf("held %d, created %d, refused %d", held, created.Load(), full.Load())
	}
}

func TestARefusedRefreshTokenEndsTheSignIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 400, map[string]any{"error": "invalid_grant"})
	}))
	defer server.Close()
	client := newGitLab()
	client.origin = func(string) string { return server.URL }
	if _, err := (gitlabCodeHost{client, "gitlab.com", "client"}).renew(context.Background(), "spent"); !errors.Is(err, errUnauthorized) {
		t.Fatal(err)
	}
}

func TestFirestoreKeepsIssuerRecords(t *testing.T) {
	docs, ctx := NewDocuments(hostedDatabase(t)), context.Background()
	id, err := randomValue(12)
	if err != nil {
		t.Fatal(err)
	}
	scope := login{Host: "github.com", Repository: "github.com/Org/Repo", Tenant: "42", Source: "github.com/Org/Repo", ExpireAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}
	if err := docs.create(ctx, loginDocs, id, scope); err != nil {
		t.Fatal(err)
	}
	var loaded login
	if err := docs.get(ctx, loginDocs, id, &loaded); err != nil || loaded.Repository != scope.Repository || loaded.Tenant != scope.Tenant || loaded.Source != scope.Source {
		t.Fatalf("scoped grant: %+v %v", loaded, err)
	}
	if err := docs.remove(ctx, loginDocs, id); err != nil {
		t.Fatal(err)
	}
	stored := projectToken{Key: id, ID: "a", Tenant: "tenant-" + id, Name: "jenkins", Created: time.Now().UTC().Truncate(time.Second)}
	if err := docs.create(ctx, tokenDocs, id, stored); err != nil {
		t.Fatal(err)
	}
	if err := docs.create(ctx, tokenDocs, id, stored); err == nil {
		t.Fatal("overwrote a document")
	}
	var got projectToken
	if err := docs.update(ctx, tokenDocs, id, &got, func() error { got.Name = "azure"; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := docs.update(ctx, tokenDocs, id, &got, func() error { got.Name = "nothing"; return ErrNotFound }); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	var found []projectToken
	if err := docs.find(ctx, tokenDocs, "tenant", stored.Tenant, func(decode func(any) error) error {
		var one projectToken
		err := decode(&one)
		found = append(found, one)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Name != "azure" || !found[0].Created.Equal(stored.Created) {
		t.Fatal(found)
	}
	if err := docs.remove(ctx, tokenDocs, id); err != nil {
		t.Fatal(err)
	}
	if err := docs.get(ctx, tokenDocs, id, &got); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}
