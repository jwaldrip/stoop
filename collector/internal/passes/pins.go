package passes

import (
	"context"
	"net/http"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

// PinPath is where the reports service pins a Buildkite pipeline's source, so
// that passes and reports hold one source for it.
const PinPath = "/v1/pins"

// pin records the source a Buildkite job named for its pipeline, or reports
// that the pipeline is pinned to another. Only the reports service may call.
func (h *Handler) pin(w http.ResponseWriter, r *http.Request) {
	if h.Reports == nil || h.Tenants == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || h.Reports(ctx, token) != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var req struct {
		Tenant string `json:"tenant"`
		Source string `json:"source"`
	}
	if !decode(w, r, &req) {
		return
	}
	source, ok := ciauth.Source(req.Source)
	if !ok || source != req.Source || !strings.HasPrefix(req.Tenant, string(ciauth.Buildkite)+":") || strings.ContainsRune(req.Tenant, '/') {
		bad(w)
		return
	}
	pinned, err := h.Tenants.Pin(ctx, req.Tenant, source, h.now())
	respond(w, struct {
		Pinned bool `json:"pinned"`
	}{pinned}, err)
}

func (s *Firestore) Pin(ctx context.Context, tenant, source string, now time.Time) (bool, error) {
	ref := s.tenant(tenant)
	pinned := false
	err := s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		record, err := readTenant(tx.Get(ref))
		if err != nil {
			return err
		}
		if record.Source != "" {
			pinned = record.Source == source
			return nil
		}
		pinned = true
		record.Source, record.LastSeen = source, now
		return tx.Set(ref, record)
	})
	return pinned && err == nil, err
}
