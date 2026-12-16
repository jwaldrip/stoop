package passes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type tenantVerifier map[string]ciauth.Identity

func (v tenantVerifier) Verify(_ context.Context, s string) (ciauth.Identity, error) {
	id, ok := v[s]
	if !ok {
		return id, oidc.ErrInvalid
	}
	return id, nil
}

type tenantIndex struct {
	Index
	allowed, read string
}

func (i *tenantIndex) Allow(_ context.Context, tenant string, _ time.Time) (bool, error) {
	i.allowed = tenant
	return true, nil
}

func (i *tenantIndex) Pathsets(_ context.Context, tenant, key, cursor string, _ time.Time) (PathsetPage, error) {
	i.read = tenant
	return PathsetPage{Pathsets: []Pathset{{ID: tenant, BlobHash: key}}}, nil
}

type tenantBlobs struct{ Blobs }

func TestHandlerTenantIsolation(t *testing.T) {
	now := time.Now()
	names := []string{"42", "gitlab:gitlab.example:42", "circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc", "buildkite:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc"}
	verifier := tenantVerifier{}
	allow := map[string]int64{}
	for _, name := range names {
		verifier[name] = ciauth.Identity{Tenant: name, RunID: "1", RunAttempt: 1, ExpiresAt: now.Add(time.Hour).Unix()}
		allow[name] = RepoQuota
	}
	index := &tenantIndex{}
	h := &Handler{Enabled: true, Verifier: verifier, Index: index, Blobs: tenantBlobs{}, Allowlist: allow}
	for _, tenant := range names {
		r := httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
		r.Header.Set("Authorization", "Bearer "+tenant)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var page PathsetPage
		if e := json.Unmarshal(w.Body.Bytes(), &page); e != nil || w.Code != 200 || len(page.Pathsets) != 1 || page.Pathsets[0].ID != tenant || index.allowed != tenant || index.read != tenant {
			t.Fatalf("tenant %s: code=%d page=%+v read=%s allowed=%s error=%v", tenant, w.Code, page, index.read, index.allowed, e)
		}
	}
	delete(allow, names[1])
	r := httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
	r.Header.Set("Authorization", "Bearer "+names[1])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("non-allowlisted tenant: %d", w.Code)
	}
	r = httptest.NewRequest(http.MethodPost, "/v1/pathsets", strings.NewReader(`{"key":"sample"}`))
	r.Header.Set("Authorization", "Bearer invalid")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token: %d", w.Code)
	}
}
