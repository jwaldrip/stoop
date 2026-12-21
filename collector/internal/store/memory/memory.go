package memory

import (
	"context"
	"sort"
	"sync"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

type Store struct {
	mu                  sync.Mutex
	jobs                map[string]store.Job
	projects            map[string]store.Project
	days                map[string]store.Day
	checkpoint          store.Checkpoint
	checkpointExists    bool
	ciLaunch, devLaunch string
}

func New() *Store {
	return &Store{jobs: map[string]store.Job{}, projects: map[string]store.Project{}, days: map[string]store.Day{}}
}

type tx struct {
	parent              *Store
	wrote               bool
	jobs                map[string]store.Job
	projects            map[string]store.Project
	ciLaunch, devLaunch string
	launchSet           bool
	days                map[string]store.Day
	checkpoint          store.Checkpoint
	checkpointSet       bool
}

func (t *tx) Job(id string) (store.Job, bool, error) {
	if t.wrote {
		return store.Job{}, false, store.ErrReadAfterWrite
	}
	v, ok := t.parent.jobs[id]
	return v, ok, nil
}

func (t *tx) Project(id string) (store.Project, bool, error) {
	if t.wrote {
		return store.Project{}, false, store.ErrReadAfterWrite
	}
	v, ok := t.parent.projects[id]
	return v, ok, nil
}

func (t *tx) Launch() (string, string, error) {
	if t.wrote {
		return "", "", store.ErrReadAfterWrite
	}
	return t.parent.ciLaunch, t.parent.devLaunch, nil
}

func (t *tx) Checkpoint() (store.Checkpoint, bool, error) {
	if t.wrote {
		return store.Checkpoint{}, false, store.ErrReadAfterWrite
	}
	return t.parent.checkpoint, t.parent.checkpointExists, nil
}

func (t *tx) Day(date string) (store.Day, bool, error) {
	if t.wrote {
		return store.Day{}, false, store.ErrReadAfterWrite
	}
	d, ok := t.parent.days[date]
	return d, ok, nil
}

func (t *tx) HasDay(from, to string) (bool, error) {
	if t.wrote {
		return false, store.ErrReadAfterWrite
	}
	for day := range t.parent.days {
		if day >= from && day <= to {
			return true, nil
		}
	}
	return false, nil
}

func (t *tx) PutDay(d store.Day) error {
	t.wrote = true
	if t.days == nil {
		t.days = make(map[string]store.Day)
	}
	if _, ok := t.days[d.Date]; ok {
		return store.ErrExists
	}
	t.days[d.Date] = d
	return nil
}

func (t *tx) PutCheckpoint(cp store.Checkpoint) error {
	t.wrote, t.checkpoint, t.checkpointSet = true, cp, true
	return nil
}

func (t *tx) PutLaunch(ci, developer string) error {
	t.wrote = true
	t.ciLaunch, t.devLaunch, t.launchSet = ci, developer, true
	return nil
}
func (t *tx) PutJob(j store.Job) error         { t.wrote = true; t.jobs[j.ID] = j; return nil }
func (t *tx) PutProject(p store.Project) error { t.wrote = true; t.projects[p.ID] = p; return nil }
func (s *Store) Update(ctx context.Context, fn func(store.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return store.ErrUnavailable
	}
	t := &tx{parent: s, jobs: map[string]store.Job{}, projects: map[string]store.Project{}}
	if err := fn(t); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return store.ErrUnavailable
	}
	for date := range t.days {
		if _, exists := s.days[date]; exists {
			return store.ErrExists
		}
	}
	for id, j := range t.jobs {
		s.jobs[id] = j
	}
	for id, p := range t.projects {
		s.projects[id] = p
	}
	if t.launchSet {
		s.ciLaunch, s.devLaunch = t.ciLaunch, t.devLaunch
	}
	for date, d := range t.days {
		s.days[date] = d
	}
	if t.checkpointSet {
		s.checkpoint, s.checkpointExists = t.checkpoint, true
	}
	return nil
}

func match(j store.Job, f store.Filter) bool {
	if j.Source != f.Source || (f.PKey != "" && j.PKey != f.PKey) {
		return false
	}
	for _, day := range f.Days {
		if j.Day == day {
			return true
		}
	}
	return false
}

func valid(f store.Filter) bool {
	return len(f.Days) > 0 && len(f.Days) <= 30 && (f.Source == store.CI || f.Source == store.Developer)
}

func (s *Store) FirstDay(ctx context.Context, source store.Source, from, to string) (string, bool, error) {
	if (source != store.CI && source != store.Developer) || !store.ValidDate(from) || !store.ValidDate(to) || from > to {
		return "", false, store.ErrBadDoc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return "", false, store.ErrUnavailable
	}
	first := ""
	for _, j := range s.jobs {
		if j.Source == source && j.Day >= from && j.Day <= to && (first == "" || j.Day < first) {
			first = j.Day
		}
	}
	return first, first != "", nil
}

func (s *Store) Count(ctx context.Context, f store.Filter) (int64, error) {
	if !valid(f) {
		return 0, store.ErrBadDoc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return 0, store.ErrUnavailable
	}
	var n int64
	for _, j := range s.jobs {
		if match(j, f) {
			n++
		}
	}
	return n, nil
}

func add(a *schema.Counters, b schema.Counters) {
	a.Checks += b.Checks
	a.Skipped += b.Skipped
	a.SkippedUnknown += b.SkippedUnknown
	a.SavedMS += b.SavedMS
	a.OverheadMS += b.OverheadMS
	if b.LargestSavedMS > a.LargestSavedMS {
		a.LargestSavedMS = b.LargestSavedMS
	}
	if b.LongestUnchangedS > a.LongestUnchangedS {
		a.LongestUnchangedS = b.LongestUnchangedS
	}
	a.InputsChecked += b.InputsChecked
}

func (s *Store) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	if !valid(f) {
		return store.Agg{}, store.ErrBadDoc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return store.Agg{}, store.ErrUnavailable
	}
	var out store.Agg
	for _, j := range s.jobs {
		if match(j, f) {
			out.Jobs++
			if j.Counters.Skipped > 0 {
				out.JobsSkipping++
			}
			add(&out.Counters, j.Counters)
			if f.Source == store.CI && f.PKey == "" && j.Timed != nil {
				if err := store.AddTimed(&out.Timed, *j.Timed); err != nil {
					return store.Agg{}, err
				}
			}
		}
	}
	return out, nil
}

func (s *Store) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	if f.PKey == "" || !valid(f) {
		return store.Sums{}, store.ErrBadDoc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return store.Sums{}, store.ErrUnavailable
	}
	var out store.Sums
	for _, j := range s.jobs {
		if match(j, f) {
			out.Jobs++
			out.SavedMS += j.Counters.SavedMS
			out.OverheadMS += j.Counters.OverheadMS
		}
	}
	return out, nil
}

func (s *Store) HasProject(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return false, store.ErrUnavailable
	}
	_, ok := s.projects[id]
	return ok, nil
}

func (s *Store) ProjectsSince(ctx context.Context, from string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return 0, store.ErrUnavailable
	}
	var n int64
	for _, p := range s.projects {
		if p.LastDay != "" && p.LastDay >= from {
			n++
		}
	}
	return n, nil
}

func (s *Store) Checkpoint(ctx context.Context) (store.Checkpoint, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return store.Checkpoint{}, false, store.ErrUnavailable
	}
	return s.checkpoint, s.checkpointExists, nil
}

func (s *Store) Days(ctx context.Context, from, to string) ([]store.Day, error) {
	if !store.ValidRange(from, to) {
		return nil, store.ErrBadDoc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return nil, store.ErrUnavailable
	}
	out := make([]store.Day, 0, 30)
	for _, d := range s.days {
		if d.Date >= from && d.Date <= to {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out, nil
}

func (s *Store) Launch(ctx context.Context) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return "", "", store.ErrUnavailable
	}
	return s.ciLaunch, s.devLaunch, nil
}

func (s *Store) MarkLaunch(ctx context.Context, source store.Source, day string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return store.ErrUnavailable
	}
	if source == store.CI && s.ciLaunch == "" {
		s.ciLaunch = day
	}
	if source == store.Developer && s.devLaunch == "" {
		s.devLaunch = day
	}
	return nil
}

func (s *Store) DeleteProject(ctx context.Context, id string, max int) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return 0, false, store.ErrUnavailable
	}
	if max <= 0 {
		return 0, false, store.ErrBadDoc
	}
	ids := make([]string, 0)
	for key, j := range s.jobs {
		if j.PKey == id {
			ids = append(ids, key)
		}
	}
	sort.Strings(ids)
	n := len(ids)
	if n > max {
		n = max
	}
	for _, key := range ids[:n] {
		delete(s.jobs, key)
	}
	complete := n == len(ids)
	if complete {
		delete(s.projects, id)
	}
	return int64(n), complete, nil
}
