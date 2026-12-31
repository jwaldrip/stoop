package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// spend charges an unlisted project for one report. A listed one is free.
func (h *Handler) spend(ctx context.Context, tenant string, listed bool, size int) (bool, error) {
	if listed {
		return true, nil
	}
	a := h.Admission
	return a.Usage.Spend(ctx, tenant, time.Now().UTC().Format(time.DateOnly), int64(size), a.Project, a.All)
}

// usageLife keeps a day's counts past the day they limit.
const usageLife = 48 * time.Hour

type usageDoc struct {
	Day      string    `firestore:"day"`
	Reports  int64     `firestore:"reports"`
	Bytes    int64     `firestore:"bytes"`
	ExpireAt time.Time `firestore:"expire_at"`
}

// NewUsage keeps the counts beside the reports, so a restart forgets nothing.
func NewUsage(client *firestore.Client) Usage { return &firestoreStore{client: client} }

func (s *firestoreStore) Spend(ctx context.Context, tenant, day string, size int64, project, all Allowance) (bool, error) {
	sum := sha256.Sum256([]byte(tenant))
	usage := s.client.Collection("usage")
	refs := []*firestore.DocumentRef{usage.Doc(hex.EncodeToString(sum[:])), usage.Doc("all")}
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
			if docs[i].Day != day {
				docs[i] = usageDoc{Day: day}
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
