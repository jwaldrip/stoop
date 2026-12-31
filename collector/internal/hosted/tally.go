package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/totals"
	"google.golang.org/api/iterator"
)

// Tally is what the public totals take from reports: the jobs of projects
// outside GitHub, and the planner's credit of unlisted GitHub repositories.
// Listed repositories' credit is read from their histories, and GitHub's job
// counts come from Metrics. Only numbers leave: no project is named.
type Tally struct {
	Jobs         int64 `firestore:"jobs"`
	JobsSkipping int64 `firestore:"jobs_skipping"`
	Checks       int64 `firestore:"checks"`
	Skipped      int64 `firestore:"skipped"`
	SavedMS      int64 `firestore:"saved_ms"`
	OverheadMS   int64 `firestore:"overhead_ms"`
	PlannedMS    int64 `firestore:"planned_ms"`
	// The homepage compares only whole jobs. These counters are a subset
	// of the job totals above, not another source of time saved.
	WorkJobs       int64 `firestore:"work_jobs"`
	WorkChecks     int64 `firestore:"work_checks"`
	WorkBaselineMS int64 `firestore:"work_baseline_ms"`
	WorkMS         int64 `firestore:"work_ms"`
	WorkSavedMS    int64 `firestore:"work_saved_ms"`
	WorkOverheadMS int64 `firestore:"work_overhead_ms"`
}

// TallyDay is one UTC day's tally and hashes of the projects outside GitHub
// counted on it.
type TallyDay struct {
	Tally
	Projects []string
}

// Counted is the cumulative tally of one job or attempt.
type Counted struct {
	Key     string // Names it across publishes.
	Project string // The project outside GitHub, else empty.
	At      time.Time
	Seq     int64 // An older or repeated one is ignored; 0 always replaces.
	Tally
}

// jobCounted tallies one job outside GitHub. Such a job sends its lookup time,
// not its overhead, so the share of it spent on commands that ran stands in.
func jobCounted(tenant string, r JobRecord) Counted {
	t := r.Totals
	c := Tally{Jobs: 1, Checks: t.Commands, Skipped: t.Skipped, SavedMS: t.SavedMS}
	if t.Skipped > 0 {
		c.JobsSkipping = 1
	}
	if t.Commands > 0 {
		c.OverheadMS = int64(float64(t.LookupMS) * float64(t.Commands-t.Skipped) / float64(t.Commands))
		if pair := r.Comparison; pair != nil && pair.Unmatched == 0 && pair.Matched == t.Commands && t.SavedMS <= pair.WithoutMS {
			c.WorkJobs, c.WorkChecks = 1, t.Commands
			c.WorkBaselineMS, c.WorkMS = pair.WithoutMS, pair.WithMS
			c.WorkSavedMS, c.WorkOverheadMS = c.SavedMS, c.OverheadMS
		}
	}
	return Counted{Key: fmt.Sprintf("job\x00%s\x00%s\x00%s\x00%d", tenant, r.Run, r.Job, r.Shard), Project: tenant, At: time.Unix(r.UpdatedAt, 0), Seq: r.Seq, Tally: c}
}

// runCounted tallies the planner's credit of one GitHub attempt.
func runCounted(repoID string, r *RunRecord) Counted {
	c := Counted{Key: "run\x00" + repoID + "\x00" + runID(r.Run.ID, r.Run.Attempt), At: time.Unix(r.Run.StartedAt, 0)}
	if ms := r.Savings.PlannerMS; r.reportMeasured() && bounded(ms, maxMilliseconds) && ms <= r.Savings.RealizedMS {
		c.PlannedMS = ms
	}
	return c
}

// add sums counts without passing what a page can hold, so that no report can
// break the reading.
func add(to *int64, more int64) {
	*to += max(0, min(more, maxJSONInteger-*to))
}

// reportedTotals is everything reports add to the public reading.
func (h *Handler) reportedTotals(ctx context.Context) (map[int64]TallyDay, error) {
	planned, err := h.plannedTotals(ctx)
	if err != nil {
		return nil, err
	}
	days, err := h.Store.Tallies(ctx, func(repo Repository) bool {
		a := h.access(repo.OwnerID, repo.ID, repo.Visibility)
		return !a.listed && a.allows(repo.Mode)
	})
	if err != nil {
		return nil, err
	}
	for day, ms := range planned {
		d := days[day]
		add(&d.PlannedMS, ms)
		days[day] = d
	}
	return days, nil
}

// includeReports adds the tallied jobs to the job reading, and the projects
// outside GitHub to its count.
func includeReports(data *totals.Response, days map[int64]TallyDay) bool {
	for _, w := range []*totals.Window{&data.Last30, &data.Since.Window} {
		from, err := time.Parse(time.DateOnly, w.From)
		if err != nil {
			return false
		}
		to, err := time.Parse(time.DateOnly, w.To)
		if err != nil || from.After(to) {
			return false
		}
		projects := map[string]bool{}
		for day := from.Unix() / secondsPerDay; day <= to.Unix()/secondsPerDay; day++ {
			d := days[day]
			add(&w.Jobs, d.Jobs)
			add(&w.JobsSkipping, d.JobsSkipping)
			add(&w.Checks, d.Checks)
			add(&w.Skipped, d.Skipped)
			add(&w.SavedMS, d.SavedMS)
			add(&w.OverheadMS, d.OverheadMS)
			if d.WorkJobs > 0 {
				// Work must be inside the timed population. Keep the
				// publisher's gross pair separate from its savings after reuse.
				if w.Timed == nil {
					w.Timed = &totals.Timed{}
				}
				if w.Work == nil {
					w.Work = &totals.Work{}
				}
				t := w.Timed
				add(&t.Jobs, d.WorkJobs)
				add(&t.Checks, d.WorkChecks)
				add(&t.BaselineMS, d.WorkBaselineMS)
				add(&t.SavedMS, d.WorkSavedMS)
				add(&t.OverheadMS, d.WorkOverheadMS)
				t.NetSavedMS = t.SavedMS - t.OverheadMS
				add(&w.Work.Jobs, d.WorkJobs)
				add(&w.Work.BaselineMS, d.WorkBaselineMS)
				add(&w.Work.WorkMS, d.WorkMS)
			}
			for _, p := range d.Projects {
				projects[p] = true
			}
		}
		w.NetSavedMS = w.SavedMS - w.OverheadMS
		if w.Projects != nil {
			add(w.Projects, int64(len(projects)))
		}
	}
	return true
}

const (
	// tallyShards spread one day's writes over several documents.
	tallyShards = 4
	// seenLife outlasts the 30 days the project count covers.
	seenLife = 32 * 24 * time.Hour
)

type countedDoc struct {
	Tally
	Seq      int64     `firestore:"seq"`
	Day      int64     `firestore:"day"`
	ExpireAt time.Time `firestore:"expire_at"`
}

type tallyDoc struct {
	Tally
	Day      int64           `firestore:"day"`
	Projects map[string]bool `firestore:"projects"`
}

// Count adds what c has gained since it was last counted to the tally of the
// day it was first counted.
func (s *firestoreStore) Count(ctx context.Context, c Counted) error {
	sum := sha256.Sum256([]byte(c.Key))
	ref := s.client.Collection("counted").Doc(hex.EncodeToString(sum[:]))
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		var old countedDoc
		snap, err := tx.Get(ref)
		exists := err == nil
		switch {
		case exists:
			if err := snap.DataTo(&old); err != nil {
				return err
			}
			if c.Seq != 0 && c.Seq <= old.Seq {
				return nil
			}
		case !missing(err):
			return err
		}
		day := c.At.Unix() / secondsPerDay
		if exists {
			day = old.Day
		}
		if err := tx.Set(ref, countedDoc{c.Tally, c.Seq, day, time.Now().UTC().Add(retention)}); err != nil {
			return err
		}
		shard := fmt.Sprintf("%d-%d", day, sum[0]%tallyShards)
		if c.Tally != old.Tally {
			if err := tx.Set(s.client.Collection("tallies").Doc(shard), map[string]any{
				"day":              day,
				"jobs":             firestore.Increment(c.Jobs - old.Jobs),
				"jobs_skipping":    firestore.Increment(c.JobsSkipping - old.JobsSkipping),
				"checks":           firestore.Increment(c.Checks - old.Checks),
				"skipped":          firestore.Increment(c.Skipped - old.Skipped),
				"saved_ms":         firestore.Increment(c.SavedMS - old.SavedMS),
				"overhead_ms":      firestore.Increment(c.OverheadMS - old.OverheadMS),
				"planned_ms":       firestore.Increment(c.PlannedMS - old.PlannedMS),
				"work_jobs":        firestore.Increment(c.WorkJobs - old.WorkJobs),
				"work_checks":      firestore.Increment(c.WorkChecks - old.WorkChecks),
				"work_baseline_ms": firestore.Increment(c.WorkBaselineMS - old.WorkBaselineMS),
				"work_ms":          firestore.Increment(c.WorkMS - old.WorkMS),
				"work_saved_ms":    firestore.Increment(c.WorkSavedMS - old.WorkSavedMS),
				"work_overhead_ms": firestore.Increment(c.WorkOverheadMS - old.WorkOverheadMS),
			}, firestore.MergeAll); err != nil {
				return err
			}
		}
		if c.Project == "" || exists {
			return nil
		}
		project := sha256.Sum256([]byte(c.Project))
		return tx.Set(s.client.Collection("seen").Doc(shard), map[string]any{
			"day":       day,
			"projects":  map[string]any{hex.EncodeToString(project[:]): true},
			"expire_at": time.Unix(day*secondsPerDay, 0).UTC().Add(seenLife),
		}, firestore.MergeAll)
	})
}

// Tallies reads every day's tally. The first read counts what was stored
// before reports were tallied; unlisted says which GitHub histories that takes.
func (s *firestoreStore) Tallies(ctx context.Context, unlisted func(Repository) bool) (map[int64]TallyDay, error) {
	if !s.backfilled.Load() {
		if err := s.backfill(ctx, unlisted); err != nil {
			return nil, err
		}
		s.backfilled.Store(true)
	}
	days := map[int64]TallyDay{}
	for _, name := range []string{"tallies", "seen"} {
		docs, err := s.client.Collection(name).Documents(ctx).GetAll()
		if err != nil {
			return nil, err
		}
		for _, snap := range docs {
			var row tallyDoc
			if err := snap.DataTo(&row); err != nil {
				return nil, err
			}
			d := days[row.Day]
			add(&d.Jobs, row.Jobs)
			add(&d.JobsSkipping, row.JobsSkipping)
			add(&d.Checks, row.Checks)
			add(&d.Skipped, row.Skipped)
			add(&d.SavedMS, row.SavedMS)
			add(&d.OverheadMS, row.OverheadMS)
			add(&d.PlannedMS, row.PlannedMS)
			add(&d.WorkJobs, row.WorkJobs)
			add(&d.WorkChecks, row.WorkChecks)
			add(&d.WorkBaselineMS, row.WorkBaselineMS)
			add(&d.WorkMS, row.WorkMS)
			add(&d.WorkSavedMS, row.WorkSavedMS)
			add(&d.WorkOverheadMS, row.WorkOverheadMS)
			for p := range row.Projects {
				d.Projects = append(d.Projects, p)
			}
			days[row.Day] = d
		}
	}
	return days, nil
}

// backfill counts the stored reports once. Count ignores what it already has,
// so an interrupted or concurrent run adds nothing twice.
func (s *firestoreStore) backfill(ctx context.Context, unlisted func(Repository) bool) error {
	done := s.client.Collection("tally_meta").Doc("backfill")
	if _, err := done.Get(ctx); err == nil {
		return nil
	} else if !missing(err) {
		return err
	}
	it := s.client.Collection("repos").Documents(ctx)
	defer it.Stop()
	for {
		snap, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(snap.Ref.ID, projectPrefix) {
			err = s.countProject(ctx, snap)
		} else {
			err = s.countRepository(ctx, snap, unlisted)
		}
		if err != nil {
			return err
		}
	}
	_, err := done.Set(ctx, map[string]any{"at": firestore.ServerTimestamp})
	return err
}

func (s *firestoreStore) countProject(ctx context.Context, snap *firestore.DocumentSnapshot) error {
	var d projectDoc
	if err := snap.DataTo(&d); err != nil {
		return err
	}
	if !d.live(time.Now()) {
		return nil
	}
	rows, err := s.runs(snap.Ref.ID, d.Generation).Documents(ctx).GetAll()
	if err != nil {
		return err
	}
	for _, r := range rows {
		var row jobDoc
		if err := r.DataTo(&row); err != nil {
			return err
		}
		if err := s.Count(ctx, jobCounted(d.Tenant, row.Record)); err != nil {
			return err
		}
	}
	return nil
}

func (s *firestoreStore) countRepository(ctx context.Context, snap *firestore.DocumentSnapshot, unlisted func(Repository) bool) error {
	var d repositoryDoc
	if err := snap.DataTo(&d); err != nil {
		return err
	}
	if d.Mode == "withdrawn" || !d.ExpireAt.After(time.Now()) || !unlisted(d.repo()) || !validRepo(d.repo()) {
		return nil
	}
	_, records, err := s.Attempts(ctx, d.repo())
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for i := range records {
		if records[i].Savings.PlannerMS == 0 {
			continue
		}
		if err := s.Count(ctx, runCounted(d.ID, &records[i])); err != nil {
			return err
		}
	}
	return nil
}
