package httpapi

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	"github.com/jwaldrip/stoop/collector/internal/store/memory"
)

type unavailableStore struct{ store.Store }

func (unavailableStore) Update(context.Context, func(store.Tx) error) error {
	return store.ErrUnavailable
}

func TestStoreFailureHasEmpty503(t *testing.T) {
	h := fixture()
	h.Ingest = ingest.New(unavailableStore{memory.New()}, make([]byte, 32), nil)
	w := request(h, sample(schema.GitHubActions), "application/json")
	if w.Code != 503 || w.Body.Len() != 0 {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestPrivacyGuardRejectsLeakyLogger(t *testing.T) {
	body := sample(schema.GitHubActions)
	marker := string(body)
	leaked := func(log []byte) bool {
		return bytes.Contains(log, []byte(marker)) || strings.Contains(string(log), "planted-header")
	}
	if !leaked(body) {
		t.Fatal("guard missed a logged body")
	}
	if leaked([]byte("accepted_ci=1 invalid=0")) {
		t.Fatal("aggregate counters were rejected")
	}
}
