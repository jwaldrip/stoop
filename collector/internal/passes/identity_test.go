package passes

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

func TestProviderStorageAndOrigin(t *testing.T) {
	gh := "42"
	gitlab := "gitlab:gitlab.example:42"
	hash := strings.Repeat("a", 64)
	if blobName(gh, hash) != "verified/42/"+hash || blobName(gitlab, hash) != "verified/"+gitlab+"/"+hash || stageName(gh, hash, "upload") != "staging/42/"+hash+"/upload" || stageName(gitlab, hash, "upload") != "staging/"+gitlab+"/"+hash+"/upload" {
		t.Fatal("provider storage paths overlap or GitHub paths changed")
	}
	origin := Origin{RepositoryID: gitlab, RunID: "123", RunAttempt: 1, Provider: ciauth.GitLab, Issuer: "https://gitlab.example", JobID: "456", ConfigRef: "config"}
	b, e := json.Marshal(origin)
	if e != nil || string(b) != `{"run_id":"123","run_attempt":1}` {
		t.Fatalf("origin wire payload %s: %v", b, e)
	}
}
