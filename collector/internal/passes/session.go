package passes

import (
	"context"
	"net/http"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

const sessionPath = "/v1/session"

// Tenants records the source each hosted tenant was first seen with.
type Tenants interface {
	// Pin stores source on first use and reports whether it matches.
	Pin(ctx context.Context, tenant, source string, now time.Time) (bool, error)
}

// session admits one relay start and pins the tenant's source. A read-only
// job writes nothing, so it pins nothing.
func (h *Handler) session(ctx context.Context, w http.ResponseWriter, r *http.Request, id ciauth.Identity, now time.Time) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Source string `json:"source"`
	}
	if !decode(w, r, &req) {
		return
	}
	source := id.Source
	if id.Provider == ciauth.Buildkite {
		// Buildkite signs no repository location, so the job names it.
		source, _ = ciauth.Source(req.Source)
	} else if req.Source != "" {
		bad(w)
		return
	}
	if source == "" {
		refuse(w, http.StatusForbidden, "source")
		return
	}
	if id.Trusted {
		ok, err := h.Tenants.Pin(ctx, id.Tenant, source, now)
		if err != nil {
			replyError(w, err)
			return
		}
		if !ok {
			refuse(w, http.StatusForbidden, "source")
			return
		}
	}
	respond(w, struct {
		Tenant string `json:"tenant"`
	}{id.Tenant}, nil)
}

type tenantRecord struct {
	Source   string    `firestore:"source"`
	LastSeen time.Time `firestore:"last_seen"`
}

func (s *Firestore) Pin(ctx context.Context, tenant, source string, now time.Time) (bool, error) {
	ref := s.Client.Collection("tenants").Doc(tenant)
	matched := false
	err := s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		matched = false
		doc, err := tx.Get(ref)
		if err != nil && !notFound(err) {
			return err
		}
		if err == nil {
			var old tenantRecord
			if err := doc.DataTo(&old); err != nil {
				return err
			}
			if old.Source != "" && old.Source != source {
				return nil
			}
		}
		matched = true
		return tx.Set(ref, tenantRecord{Source: source, LastSeen: now})
	})
	return matched && err == nil, err
}
