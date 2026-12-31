package hosted

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/totals"
	"google.golang.org/api/iterator"
)

// The signed-out report and stoop.build use the same snapshot. No repository
// selectors, credentials or per-project data belong on this endpoint.
func (h *Handler) serveTotals(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest)
		return
	}
	if h.metrics == nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	data := h.metrics.publicTotals(r.Context())
	if data == nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

func (h *Handler) plannedTotals(ctx context.Context) (map[int64]int64, error) {
	// Only listed histories are scanned, so the read doesn't grow with the
	// number of publishers. Everyone else's reports are tallied as they arrive.
	var owners []string
	for owner := range h.Owners {
		owners = append(owners, owner)
	}
	for _, owner := range h.Repositories {
		if _, listed := h.Owners[owner]; !listed && !slices.Contains(owners, owner) {
			owners = append(owners, owner)
		}
	}
	return h.Store.Planned(ctx, owners, func(repo Repository) bool {
		a := h.access(repo.OwnerID, repo.ID, repo.Visibility)
		return a.listed && a.allows(repo.Mode)
	})
}

// Planned reads the same generation and command-free index as a repository
// view. Listing the runs collection group would also include old generations
// and index blocks. Only the UTC day and its combined credit leave this read.
func (s *firestoreStore) Planned(parent context.Context, owners []string, admit func(Repository) bool) (map[int64]int64, error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	days := make(map[int64]int64)
	var mu sync.Mutex
	var wg sync.WaitGroup
	work := make(chan Repository)
	for range 4 {
		wg.Go(func() {
			for repo := range work {
				_, records, err := s.Attempts(ctx, repo)
				if errors.Is(err, ErrNotFound) {
					// Expired, withdrawn or replaced since the listing.
					continue
				}
				if err != nil {
					cancel(err)
					return
				}
				mu.Lock()
				err = accumulatePlanned(days, repo, records)
				mu.Unlock()
				if err != nil {
					cancel(err)
					return
				}
			}
		})
	}
	// A Firestore "in" filter takes 30 values. Projects outside GitHub have no
	// owner_id, so they are never read.
	for chunk := range slices.Chunk(owners, 30) {
		it := s.client.Collection("repos").Where("owner_id", "in", chunk).Documents(ctx)
		for ctx.Err() == nil {
			snap, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				cancel(err)
				break
			}
			var d repositoryDoc
			if err := snap.DataTo(&d); err != nil {
				cancel(err)
				break
			}
			if d.Mode == "withdrawn" || !d.ExpireAt.After(time.Now()) || !admit(d.repo()) {
				continue
			}
			if d.ID != snap.Ref.ID || !validRepo(d.repo()) {
				cancel(errors.New("invalid report repository"))
				break
			}
			select {
			case work <- d.repo():
			case <-ctx.Done():
			}
		}
		it.Stop()
	}
	close(work)
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return days, nil
}

// The job collector already accounts for work stooped after launch. A
// published attempt replaces its predecessor; Attempts returns one record
// per (run, attempt). Neither projected work nor badge snapshots are additive.
func accumulatePlanned(days map[int64]int64, repo Repository, records []RunRecord) error {
	for i := range records {
		r := &records[i]
		if !r.reportMeasured() || r.Savings.PlannerMS == 0 {
			continue
		}
		day, ms := r.Run.StartedAt/secondsPerDay, r.Savings.PlannerMS
		if r.Mode != repo.Mode || !bounded(ms, maxMilliseconds) || ms > r.Savings.RealizedMS || days[day] > maxJSONInteger-ms {
			return errors.New("invalid planner credit")
		}
		days[day] += ms
	}
	return nil
}

// Use the collector's UTC date boundaries, not the time this request happened
// to finish. Reports expire, so the lifetime reading names its shorter history.
func includePlanned(data *totals.Response, days map[int64]TallyDay) bool {
	last, since := &data.Last30, &data.Since.Window
	to, err := time.Parse(time.DateOnly, last.To)
	if err != nil || since.To != last.To {
		return false
	}
	oldest := max(since.From, to.Add(24*time.Hour-retention).Format(time.DateOnly))
	for _, w := range []*totals.Window{last, since} {
		from, err := time.Parse(time.DateOnly, max(w.From, oldest))
		if err != nil || from.After(to) || w.Planned != nil || w.NetSavedMS != w.SavedMS-w.OverheadMS {
			return false
		}
		p := &totals.Planned{From: from.Format(time.DateOnly)}
		for day := from.Unix() / secondsPerDay; day <= to.Unix()/secondsPerDay; day++ {
			ms := days[day].PlannedMS
			if ms < 0 {
				return false
			}
			// A report can't claim so much that the page stops adding up.
			p.SavedMS += min(ms, maxJSONInteger-w.SavedMS-p.SavedMS)
		}
		w.Planned = p
		w.SavedMS += p.SavedMS
		w.NetSavedMS += p.SavedMS
	}
	return true
}
