package passes

import (
	"context"
	"net/http"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

const (
	sessionPath = "/v1/session"
	// An operator reset of a pinned source takes effect within this time.
	pinCache = time.Minute
)

// Tenants records the source each hosted tenant was first seen with.
type Tenants interface {
	// Pin stores source on first use and reports whether it matches.
	Pin(ctx context.Context, tenant, source string, now time.Time) (bool, error)
}

type pinned struct {
	source string
	until  time.Time
}

// session admits one relay start and pins the tenant's source.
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
	ok, err := h.Tenants.Pin(ctx, id.Tenant, source, now)
	if err != nil {
		replyError(w, err)
		return
	}
	if !ok {
		refuse(w, http.StatusForbidden, "source")
		return
	}
	respond(w, struct {
		Tenant string `json:"tenant"`
	}{id.Tenant}, nil)
}

// pinnedSource reports whether id comes from its tenant's pinned source.
// CircleCI gives a fork's build the upstream project's identity, so only the
// signed checkout source separates them, on every request.
func (h *Handler) pinnedSource(ctx context.Context, id ciauth.Identity, now time.Time) (bool, error) {
	if id.Source == "" {
		return false, nil
	}
	h.mu.Lock()
	cached := h.pins[id.Tenant]
	h.mu.Unlock()
	if cached.source == id.Source && now.Before(cached.until) {
		return true, nil
	}
	ok, err := h.Tenants.Pin(ctx, id.Tenant, id.Source, now)
	if err != nil || !ok {
		return false, err
	}
	h.mu.Lock()
	if h.pins == nil {
		h.pins = map[string]pinned{}
	}
	h.pins[id.Tenant] = pinned{id.Source, now.Add(pinCache)}
	h.mu.Unlock()
	return true, nil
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
