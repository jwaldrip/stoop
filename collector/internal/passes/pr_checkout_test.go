package passes

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

type checkoutIndex struct {
	Index
	page CandidatePage
}

func (i checkoutIndex) Allow(context.Context, string, time.Time) (bool, error) {
	return true, nil
}

func (i checkoutIndex) Candidates(context.Context, string, string, string, time.Time) (CandidatePage, error) {
	return i.page, nil
}

func (i checkoutIndex) Find(context.Context, string, string, []Probe, time.Time) ([]Pass, error) {
	return []Pass{i.page.Candidates[0].Pass}, nil
}

func validCheckoutOrigin() Origin {
	sha := strings.Repeat("a", 40)
	return Origin{
		RepositoryID: "42", RunID: "12", RunAttempt: 1,
		Provider: ciauth.GitHub, Issuer: "https://token.actions.githubusercontent.com",
		Event: "pull_request", Ref: "refs/pull/17/merge", Actor: "private-actor",
		ConfigRef: "private-owner/private-repo/.github/workflows/private.yml@refs/pull/17/merge",
		SHA:       sha, WorkflowSHA: sha, JobID: "123",
	}
}

func TestCheckoutOriginValidation(t *testing.T) {
	valid := validCheckoutOrigin()
	if got := checkoutForOrigin(valid, "42"); got == nil || got.SHA != valid.SHA || got.JobID != valid.JobID {
		t.Fatalf("valid origin: %#v", got)
	}
	for _, tc := range []struct {
		name   string
		change func(*Origin)
	}{
		{"legacy", func(o *Origin) { *o = Origin{RunID: "12", RunAttempt: 1} }},
		{"provider", func(o *Origin) { o.Provider = ciauth.GitLab }},
		{"issuer", func(o *Origin) { o.Issuer = "https://other.example" }},
		{"tenant", func(o *Origin) { o.RepositoryID = "43" }},
		{"event", func(o *Origin) { o.Event = "pull_request_target" }},
		{"missing actor", func(o *Origin) { o.Actor = "" }},
		{"invalid actor", func(o *Origin) { o.Actor = " " }},
		{"dependabot", func(o *Origin) { o.Actor = "dependabot[bot]" }},
		{"forged ref", func(o *Origin) { o.Ref = "refs/pull/17/head" }},
		{"zero pull", func(o *Origin) { o.Ref = "refs/pull/0/merge" }},
		{"different workflow ref", func(o *Origin) { o.ConfigRef = strings.Replace(o.ConfigRef, "/17/", "/18/", 1) }},
		{"invalid workflow path", func(o *Origin) { o.ConfigRef = "private-owner/private-repo/elsewhere/private.yml@" + o.Ref }},
		{"delegated workflow", func(o *Origin) { o.JobWorkflowRef = "foreign/repo/.github/workflows/private.yml@" + o.Ref }},
		{"sha mismatch", func(o *Origin) { o.WorkflowSHA = strings.Repeat("b", 40) }},
		{"uppercase sha", func(o *Origin) { o.SHA = strings.Repeat("A", 40); o.WorkflowSHA = o.SHA }},
		{"short sha", func(o *Origin) { o.SHA = "a"; o.WorkflowSHA = o.SHA }},
		{"missing check", func(o *Origin) { o.JobID = "" }},
		{"zero check", func(o *Origin) { o.JobID = "0" }},
		{"invalid check", func(o *Origin) { o.JobID = "1e3" }},
		{"overflow check", func(o *Origin) { o.JobID = "18446744073709551616" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := valid
			tc.change(&origin)
			if got := checkoutForOrigin(origin, "42"); got != nil {
				t.Fatalf("invalid origin returned %#v", got)
			}
		})
	}
}

func TestCheckoutCandidatesSealedOnly(t *testing.T) {
	now := time.Now()
	primary := validCheckoutOrigin()
	alternate := primary
	alternate.RunID, alternate.JobID, alternate.SHA = "13", "456", strings.Repeat("b", 40)
	alternate.WorkflowSHA = alternate.SHA
	legacy := Origin{RunID: "14", RunAttempt: 1}
	page := CandidatePage{Candidates: []Candidate{
		{Pass: Pass{Signature: "s", ProofHash: "primary-proof", Origin: primary}, Pathset: Pathset{ID: "ps", BlobHash: "blob"}, Content: "content", Producers: []Producer{
			{Origin: alternate, ProofHash: "alternate-proof"},
			{Origin: legacy, ProofHash: "legacy-proof"},
		}},
		{Pass: Pass{Signature: "legacy", ProofHash: "legacy-primary", Origin: legacy}, Producers: []Producer{{Origin: alternate, ProofHash: "alternate-proof"}}},
	}}
	id := ciauth.Identity{Trusted: true, Tenant: "42", RunID: "1", RunAttempt: 1, ExpiresAt: now.Add(time.Hour).Unix()}
	call := func(sealed bool, path string) *httptest.ResponseRecorder {
		key := "legacy-key"
		if sealed {
			key = "sk1-" + strings.Repeat("a", 64)
		}
		body := `{"key":"` + key + `"}`
		if path == "/v1/passes:find" {
			body = `{"key":"` + key + `","probes":[]}`
		}
		h := Handler{Enabled: true, Sealed: sealed, Verifier: tenantVerifier{"token": id}, Index: checkoutIndex{page: page}, Blobs: &GCS{Sealed: sealed}, Allowlist: map[string]*int64{"42": nil}, Now: func() time.Time { return now }}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s sealed=%v: %d %s", path, sealed, w.Code, w.Body.String())
		}
		return w
	}
	response := call(true, "/v1/passes:candidates").Body.String()
	var decoded struct {
		Candidates []struct {
			PRCheckout *candidateCheckout `json:"pr_checkout"`
			Producers  []struct {
				PRCheckout *candidateCheckout `json:"pr_checkout"`
				ProofHash  string             `json:"proof_hash"`
			} `json:"producers"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(response), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Candidates) != 2 || decoded.Candidates[0].PRCheckout == nil || decoded.Candidates[0].PRCheckout.JobID != "123" || len(decoded.Candidates[0].Producers) != 2 || decoded.Candidates[0].Producers[0].PRCheckout == nil || decoded.Candidates[0].Producers[0].PRCheckout.JobID != "456" || decoded.Candidates[0].Producers[0].ProofHash != "alternate-proof" || decoded.Candidates[0].Producers[1].PRCheckout != nil || decoded.Candidates[1].PRCheckout != nil || decoded.Candidates[1].Producers[0].PRCheckout == nil {
		t.Fatalf("incorrect candidate metadata: %s", response)
	}
	for _, secret := range []string{primary.Actor, primary.ConfigRef, primary.Ref, primary.Issuer, "private-owner", "private-repo", "workflow_sha", "repository_id", "job_workflow_ref", "actor", "issuer"} {
		if strings.Contains(response, secret) {
			t.Fatalf("response leaks %q: %s", secret, response)
		}
	}
	for _, w := range []*httptest.ResponseRecorder{call(false, "/v1/passes:candidates"), call(true, "/v1/passes:find")} {
		if strings.Contains(w.Body.String(), "pr_checkout") || strings.Contains(w.Body.String(), primary.Actor) || strings.Contains(w.Body.String(), primary.SHA) {
			t.Fatalf("metadata exposed outside sealed candidates: %s", w.Body.String())
		}
	}
}
