package passes

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

const sessionPath = "/v1/session"

// Who holds a tenant's pass key, as a session states and answers it.
const (
	customerCustody = "customer" // The job has STOOP_SECRET_KEY.
	noCustody       = "none"     // The job has no key and asks for one.
	stoopCustody    = "stoop"    // The service holds the tenant's key.
)

// Enrollment is what the service knows about a tenant after a session.
type Enrollment struct {
	// Pinned reports whether the source matches the one first enrolled.
	Pinned bool
	// Customer reports that the tenant brings its own key. It never changes back.
	Customer bool
	// Key is the hosted key, released only when the session may mint it.
	Key string
}

// Tenants records each hosted tenant's source and key custody.
type Tenants interface {
	// Enroll pins source on first use. A customer session records that the
	// tenant holds its own key. Otherwise, when mint allows, it returns the
	// tenant's hosted key, creating it on first release. A refused session
	// writes nothing.
	Enroll(ctx context.Context, tenant, source string, customer, mint bool, now time.Time) (Enrollment, error)
	// Enrolled reports whether a session has settled the tenant's custody.
	Enrolled(ctx context.Context, tenant string) (bool, error)
	// Pin records source on first use and reports whether it matches.
	Pin(ctx context.Context, tenant, source string, now time.Time) (bool, error)
}

type sessionResponse struct {
	Tenant  string `json:"tenant"`
	Custody string `json:"custody"`
	Key     string `json:"key,omitempty"`
}

// session admits one relay start, pins the tenant's source and settles who
// holds its key. A read-only job writes nothing and is never given a key.
func (h *Handler) session(ctx context.Context, w http.ResponseWriter, r *http.Request, id ciauth.Identity, now time.Time) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Custody string `json:"custody"`
		Source  string `json:"source"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Custody != customerCustody && req.Custody != noCustody {
		bad(w)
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
	customer := req.Custody == customerCustody
	if !id.Trusted {
		if !customer {
			refuse(w, http.StatusForbidden, "untrusted")
			return
		}
		respond(w, sessionResponse{Tenant: id.Tenant, Custody: customerCustody}, nil)
		return
	}
	mint := false
	if !customer && h.Release[id.Provider] {
		public, err := h.public(ctx, id, source)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		mint = public
	}
	enrolled, err := h.Tenants.Enroll(ctx, id.Tenant, source, customer, mint, now)
	switch {
	case err != nil:
		replyError(w, err)
	case !enrolled.Pinned:
		refuse(w, http.StatusForbidden, "source")
	case customer:
		respond(w, sessionResponse{Tenant: id.Tenant, Custody: customerCustody}, nil)
	case enrolled.Key == "":
		refuse(w, http.StatusForbidden, "custody")
	default:
		respond(w, sessionResponse{Tenant: id.Tenant, Custody: stoopCustody, Key: enrolled.Key}, nil)
	}
}

// public reports whether the project is public. GitHub and GitLab sign that.
// CircleCI and Buildkite do not, so their source must be readable by anyone.
// Buildkite signs no source, so it must also hold the signed commit. A
// Bitbucket token that calls its repository private is believed; any other is
// checked like CircleCI's.
func (h *Handler) public(ctx context.Context, id ciauth.Identity, source string) (bool, error) {
	switch id.Provider {
	case ciauth.GitHub, ciauth.GitLab:
		return id.Visibility == "public", nil
	case ciauth.Bitbucket:
		if id.Visibility == "private" {
			return false, nil
		}
	}
	if h.Public == nil || (id.Provider == ciauth.Buildkite && id.SHA == "") {
		return false, nil
	}
	commit := ""
	if id.Provider == ciauth.Buildkite {
		commit = id.SHA
	}
	return h.Public(ctx, source, commit)
}

// enrolled reports whether tenant has settled its custody. Custody is settled
// once and for good, so a settled answer is kept.
func (h *Handler) enrolled(ctx context.Context, tenant string) (bool, error) {
	if _, ok := h.settled.Load(tenant); ok {
		return true, nil
	}
	ok, err := h.Tenants.Enrolled(ctx, tenant)
	if ok && err == nil {
		h.settled.Store(tenant, struct{}{})
	}
	return ok, err
}

type tenantRecord struct {
	Source   string    `firestore:"source"`
	LastSeen time.Time `firestore:"last_seen"`
	Custody  string    `firestore:"custody,omitempty"`
	// Key is the hosted key. No route but the session returns it, and nothing
	// logs it.
	Key string `firestore:"key,omitempty"`
	// Plan holds the tenant's own limits, set by an operator.
	Plan *Limits `firestore:"plan,omitempty"`
	// The meter writes the provider account that the tenant's tokens name.
	Provider string `firestore:"provider,omitempty"`
	Issuer   string `firestore:"issuer,omitempty"`
	OwnerID  string `firestore:"owner_id,omitempty"`
}

// newPassKey makes a key in the form the client reads as STOOP_SECRET_KEY.
func newPassKey() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "stoopsk1_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Firestore) tenant(tenant string) *firestore.DocumentRef {
	return s.Client.Collection("tenants").Doc(tenant)
}

func readTenant(doc *firestore.DocumentSnapshot, err error) (tenantRecord, error) {
	var record tenantRecord
	if notFound(err) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	err = doc.DataTo(&record)
	return record, err
}

func (s *Firestore) Enroll(ctx context.Context, tenant, source string, customer, mint bool, now time.Time) (Enrollment, error) {
	ref := s.tenant(tenant)
	var out Enrollment
	err := s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		out = Enrollment{}
		record, err := readTenant(tx.Get(ref))
		if err != nil {
			return err
		}
		if record.Source != "" && record.Source != source {
			return nil
		}
		out.Pinned = true
		switch {
		case customer:
			record.Custody, record.Key = customerCustody, ""
			out.Customer = true
		case record.Custody == customerCustody:
			out.Customer = true
			return nil
		case !mint:
			return nil
		default:
			if record.Key == "" {
				if record.Key, err = newPassKey(); err != nil {
					return err
				}
			}
			record.Custody, out.Key = stoopCustody, record.Key
		}
		record.Source, record.LastSeen = source, now
		return tx.Set(ref, record)
	})
	if err != nil {
		return Enrollment{}, err
	}
	return out, nil
}

func (s *Firestore) Enrolled(ctx context.Context, tenant string) (bool, error) {
	record, err := readTenant(s.tenant(tenant).Get(ctx))
	return record.Custody != "", err
}
