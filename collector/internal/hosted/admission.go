package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
)

// Allowance is what may be published in one UTC date.
type Allowance struct{ Reports, Bytes int64 }

// Admission decides which projects beside the listed ones publish and are
// read. The zero value admits only listed projects.
type Admission struct {
	// Deny holds tenant keys and GitHub repository IDs refused even when listed.
	Deny map[string]bool
	// Open admits any project whose identity verifies. Unlisted projects then
	// publish within Project each and All together, counted in Usage.
	Open         bool
	Project, All Allowance
	Usage        Usage
}

// OpenAdmission admits any project within the hosted service's ceilings. With
// reports kept 90 days, All bounds what unlisted projects can ever hold.
func OpenAdmission(usage Usage) Admission {
	return Admission{
		Open:    true,
		Project: Allowance{Reports: 1000, Bytes: 32 << 20},
		All:     Allowance{Reports: 10000, Bytes: 256 << 20},
		Usage:   usage,
	}
}

// Daily ceilings bound what unlisted projects store. These bound, per minute,
// the work they cause before and after that: provider calls, datastore reads
// and the reads of anyone who isn't signed in. Each is shared by all of them,
// so none takes anything from a listed project.
const (
	projectAttempts  = 60  // publishes of one unlisted project
	unlistedAttempts = 600 // publishes of all of them
	unlistedViews    = 120 // report views of all of them
	unlistedScans    = 20  // times their job rows are read from the store
	// signedOutLookups covers finding any report that no list names.
	signedOutLookups = 600

	unlistedRows = 200         // raw job documents per legacy or detail read
	rowsLife     = time.Minute // how long compact projections may be served again
	maxHeldRows  = 50000       // total across all cached projects and views
	maxRemember  = 500
)

// errBusy is a read refused because the shared budget is spent.
var errBusy = errors.New("unlisted report budget exhausted")

type heldRows struct {
	rows  []JobRecord
	more  bool
	until time.Time
}

// reserve charges an unlisted project for one report before any work is done
// for it, so a refused one costs nothing further. A listed one is free.
func (h *Handler) reserve(ctx context.Context, tenant string, listed bool, size int) (bool, error) {
	if listed {
		return true, nil
	}
	day := time.Now().UTC().Format(time.DateOnly)
	h.mu.Lock()
	full := h.full[tenant] == day
	h.mu.Unlock()
	if full || !h.permit("unlisted-publish:"+tenant, projectAttempts) || !h.permit("unlisted-publishes", unlistedAttempts) {
		return false, nil
	}
	a := h.Admission
	ok, err := a.Usage.Spend(ctx, tenant, day, int64(size), a.Project, a.All)
	if err == nil && !ok {
		// Ask the store no more today.
		h.mu.Lock()
		if h.full == nil || len(h.full) >= maxRemember {
			h.full = map[string]string{}
		}
		h.full[tenant] = day
		h.mu.Unlock()
	}
	return ok, err
}

// permitView spends the views that all unlisted projects share.
func (h *Handler) permitView(listed bool) bool {
	return listed || h.permit("unlisted-views", unlistedViews)
}

// jobs runs after the reader check on every request. The legacy JSON feed
// keeps its short window. Dashboard pages use the whole compact projection.
// Neither read includes command detail.
func (h *Handler) jobs(ctx context.Context, project Project, legacy bool) ([]JobRecord, bool, error) {
	listed := h.providers.Projects[project.Tenant]
	key := project.Tenant + "\x00" + project.Generation
	if legacy {
		key += "\x00legacy"
	}
	if !listed {
		h.mu.Lock()
		held, ok := h.rows[key]
		h.mu.Unlock()
		if ok && time.Now().Before(held.until) {
			return held.rows, held.more, nil
		}
		if !h.permit("unlisted-scans", unlistedScans) {
			return nil, false, errBusy
		}
	}
	var rows []JobRecord
	var more bool
	var err error
	if legacy {
		limit := projectRows
		if !listed {
			limit = unlistedRows
		}
		rows, more, err = h.providers.store.Jobs(ctx, project, limit)
	} else {
		rows, err = h.providers.store.Rows(ctx, project)
	}
	if err == nil && !listed && len(rows) <= maxHeldRows {
		h.holdJobs(key, rows, more)
	}
	return rows, more, err
}

func (h *Handler) holdJobs(key string, rows []JobRecord, more bool) {
	now := time.Now()
	until := now.Add(rowsLife)
	// Rows are newest first. Never serve the oldest beyond its retention.
	if len(rows) > 0 {
		if end := time.Unix(rows[len(rows)-1].UpdatedAt, 0).Add(retention); end.Before(until) {
			until = end
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	size := len(rows)
	for k, held := range h.rows {
		if k == key || !now.Before(held.until) {
			delete(h.rows, k)
		} else {
			size += len(held.rows)
		}
	}
	if size > maxHeldRows || len(h.rows) >= maxRemember {
		return
	}
	if h.rows == nil {
		h.rows = map[string]heldRows{}
	}
	h.rows[key] = heldRows{rows, more, until}
}

// Usage counts what unlisted projects publish.
type Usage interface {
	// Spend adds one report of size bytes to the tenant's and everyone's use on
	// day, or reports false, adding nothing, when either allowance is full.
	Spend(ctx context.Context, tenant, day string, size int64, project, all Allowance) (bool, error)
}

// denied reports a refused project, either by its key or, for CircleCI, by its
// project whatever source it builds.
func (h *Handler) denied(tenant string) bool {
	if p := strings.SplitN(tenant, ":", 4); len(p) == 4 && p[0] == "circleci" && h.Admission.Deny["circleci:"+p[1]+":"+p[2]] {
		return true
	}
	return h.Admission.Deny[tenant]
}

// admits reports whether a project outside GitHub may publish and be read,
// and whether it is listed.
func (h *Handler) admits(tenant string) (admitted, listed bool) {
	if h.denied(tenant) {
		return false, false
	}
	listed = h.providers.Projects[tenant]
	return listed || h.Admission.Open, listed
}

// usageLife keeps a day's counts past the day they limit.
const usageLife = 48 * time.Hour

type usageDoc struct {
	Reports  int64     `firestore:"reports"`
	Bytes    int64     `firestore:"bytes"`
	ExpireAt time.Time `firestore:"expire_at"`
}

// NewUsage keeps the counts beside the reports, so a restart forgets nothing.
func NewUsage(client *firestore.Client) Usage { return &firestoreStore{client: client} }

func (s *firestoreStore) Spend(ctx context.Context, tenant, day string, size int64, project, all Allowance) (bool, error) {
	// One document per date, so a request from before midnight can't reset the
	// new date's counts.
	sum := sha256.Sum256([]byte(tenant))
	usage := s.client.Collection("usage")
	refs := []*firestore.DocumentRef{usage.Doc(day + "-" + hex.EncodeToString(sum[:])), usage.Doc(day + "-all")}
	allowances := []Allowance{project, all}
	spent := false
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		spent = false
		snaps, err := tx.GetAll(refs)
		if err != nil {
			return err
		}
		docs := make([]usageDoc, len(refs))
		for i, snap := range snaps {
			if snap.Exists() {
				if err := snap.DataTo(&docs[i]); err != nil {
					return err
				}
			}
			if docs[i].Reports >= allowances[i].Reports || size > allowances[i].Bytes-docs[i].Bytes {
				return nil
			}
		}
		expires := time.Now().UTC().Add(usageLife)
		for i, d := range docs {
			d.Reports++
			d.Bytes += size
			d.ExpireAt = expires
			if err := tx.Set(refs[i], d); err != nil {
				return err
			}
		}
		spent = true
		return nil
	})
	return spent, err
}
