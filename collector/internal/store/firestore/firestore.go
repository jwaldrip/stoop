package firestorestore

import (
	"context"
	"errors"
	"sync"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

const (
	daysCollection        = "days-v2"
	checkpointsCollection = "checkpoints-v2"
)

type Store struct {
	client *firestore.Client
	gate   chan struct{}
}

func New(client *firestore.Client) *Store {
	return &Store{client: client}
}

// NewForEmulator enables the emulator's transaction lock workaround.
func NewForEmulator(client *firestore.Client) *Store {
	return &Store{client: client, gate: make(chan struct{}, 1)}
}

func class(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrReadAfterWrite) || errors.Is(err, store.ErrBadDoc) || errors.Is(err, store.ErrExists) || errors.Is(err, store.ErrOutOfOrder) {
		return err
	}
	if status.Code(err) == codes.AlreadyExists {
		return store.ErrExists
	}
	if status.Code(err) == codes.FailedPrecondition {
		return store.ErrIndexMissing
	}
	return store.ErrUnavailable
}

func fields(m map[string]interface{}, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := m[name]; !ok {
			return false
		}
	}
	return true
}

func stringField(m map[string]interface{}, name string) (string, bool) {
	v, ok := m[name].(string)
	return v, ok
}

func intField(m map[string]interface{}, name string) (int64, bool) {
	v, ok := m[name].(int64)
	return v, ok
}

func timeField(m map[string]interface{}, name string) (time.Time, bool) {
	v, ok := m[name].(time.Time)
	return v, ok
}

var (
	counterNames = []string{"checks", "skipped", "skipped_unknown", "saved_ms", "overhead_ms", "largest_saved_ms", "longest_unchanged_s", "inputs_checked"}
	timedNames   = []string{"timed_jobs", "timed_checks", "timed_saved_ms", "timed_overhead_ms", "timed_baseline_ms"}
	workNames    = []string{"work_jobs", "work_baseline_ms", "work_ms"}
)

func fieldsWithTimed(m map[string]interface{}, names []string) bool {
	timed := append(append([]string{}, names...), timedNames...)
	return fields(m, names...) || fields(m, timed...) || fields(m, append(timed, workNames...)...)
}

func putTimed(m map[string]interface{}, t store.Timed) {
	if t.Jobs == 0 {
		return
	}
	m["timed_jobs"], m["timed_checks"], m["timed_saved_ms"] = t.Jobs, t.Checks, t.SavedMS
	m["timed_overhead_ms"], m["timed_baseline_ms"] = t.OverheadMS, t.BaselineMS
	if t.Work.Jobs != 0 {
		m["work_jobs"], m["work_baseline_ms"], m["work_ms"] = t.Work.Jobs, t.Work.BaselineMS, t.Work.WorkMS
	}
}

func readTimed(m map[string]interface{}) (store.Timed, error) {
	var t store.Timed
	if _, ok := m["timed_jobs"]; !ok {
		return t, nil
	}
	targets := []*int64{&t.Jobs, &t.Checks, &t.SavedMS, &t.OverheadMS, &t.BaselineMS}
	for i, name := range timedNames {
		value, ok := intField(m, name)
		if !ok || value < 0 {
			return store.Timed{}, store.ErrBadDoc
		}
		*targets[i] = value
	}
	if t.Jobs == 0 {
		return store.Timed{}, store.ErrBadDoc
	}
	if _, ok := m["work_jobs"]; ok {
		targets := []*int64{&t.Work.Jobs, &t.Work.BaselineMS, &t.Work.WorkMS}
		for i, name := range workNames {
			value, ok := intField(m, name)
			if !ok || value < 0 {
				return store.Timed{}, store.ErrBadDoc
			}
			*targets[i] = value
		}
		if t.Work.Jobs == 0 || !store.ValidWork(t.Work, t) {
			return store.Timed{}, store.ErrBadDoc
		}
	}
	return t, nil
}

func counterMap(c schema.Counters) map[string]interface{} {
	return map[string]interface{}{"checks": c.Checks, "skipped": c.Skipped, "skipped_unknown": c.SkippedUnknown, "saved_ms": c.SavedMS, "overhead_ms": c.OverheadMS, "largest_saved_ms": c.LargestSavedMS, "longest_unchanged_s": c.LongestUnchangedS, "inputs_checked": c.InputsChecked}
}

func counters(m map[string]interface{}) (schema.Counters, error) {
	var c schema.Counters
	values := []*int64{&c.Checks, &c.Skipped, &c.SkippedUnknown, &c.SavedMS, &c.OverheadMS, &c.LargestSavedMS, &c.LongestUnchangedS, &c.InputsChecked}
	for i, name := range counterNames {
		value, ok := intField(m, name)
		if !ok {
			return schema.Counters{}, store.ErrBadDoc
		}
		*values[i] = value
	}
	return c, nil
}

func jobMap(j store.Job) map[string]interface{} {
	m := counterMap(j.Counters)
	m["pkey"] = j.PKey
	m["source"] = string(j.Source)
	m["day"] = j.Day
	m["established"] = j.Established
	m["seq"] = j.Seq
	m["accepted_at"] = j.AcceptedAt
	m["expire_at"] = j.ExpireAt
	if j.Timed != nil {
		putTimed(m, *j.Timed)
	}
	return m
}

func projectMap(p store.Project) map[string]interface{} {
	return map[string]interface{}{"last_day": p.LastDay, "prev_day": p.PrevDay, "dev_last_day": p.DevLastDay, "dev_prev_day": p.DevPrevDay, "expire_at": p.ExpireAt}
}

func readJob(id string, m map[string]interface{}) (store.Job, error) {
	names := append([]string{"pkey", "source", "day", "established", "seq", "accepted_at", "expire_at"}, counterNames...)
	if !fieldsWithTimed(m, names) {
		return store.Job{}, store.ErrBadDoc
	}
	var j store.Job
	j.ID = id
	var ok bool
	if j.PKey, ok = stringField(m, "pkey"); !ok {
		return j, store.ErrBadDoc
	}
	source, ok := stringField(m, "source")
	if !ok {
		return j, store.ErrBadDoc
	}
	j.Source = store.Source(source)
	if j.Day, ok = stringField(m, "day"); !ok {
		return j, store.ErrBadDoc
	}
	if j.Established, ok = m["established"].(bool); !ok {
		return j, store.ErrBadDoc
	}
	if j.Seq, ok = intField(m, "seq"); !ok {
		return j, store.ErrBadDoc
	}
	if j.AcceptedAt, ok = timeField(m, "accepted_at"); !ok {
		return j, store.ErrBadDoc
	}
	if j.ExpireAt, ok = timeField(m, "expire_at"); !ok {
		return j, store.ErrBadDoc
	}
	var err error
	j.Counters, err = counters(m)
	if err != nil {
		return j, err
	}
	if _, ok := m["timed_jobs"]; ok {
		t, err := readTimed(m)
		if err != nil || j.Source != store.CI || t.Jobs != 1 || t.Checks != j.Counters.Checks ||
			t.SavedMS != j.Counters.SavedMS || t.OverheadMS != j.Counters.OverheadMS ||
			j.Counters.SkippedUnknown != 0 || t.BaselineMS < t.SavedMS || t.BaselineMS > 1_209_600_000 ||
			(t.Work.Jobs != 0 && (t.Work.BaselineMS != t.BaselineMS || t.Work.BaselineMS-t.Work.WorkMS < t.SavedMS ||
				(j.Counters.Skipped == 0 && t.Work.WorkMS != t.Work.BaselineMS))) {
			return j, store.ErrBadDoc
		}
		j.Timed = &t
	}
	return j, nil
}

func readProject(id string, m map[string]interface{}) (store.Project, error) {
	if !fields(m, "last_day", "prev_day", "dev_last_day", "dev_prev_day", "expire_at") {
		return store.Project{}, store.ErrBadDoc
	}
	p := store.Project{ID: id}
	var ok bool
	if p.LastDay, ok = stringField(m, "last_day"); !ok {
		return p, store.ErrBadDoc
	}
	if p.PrevDay, ok = stringField(m, "prev_day"); !ok {
		return p, store.ErrBadDoc
	}
	if p.DevLastDay, ok = stringField(m, "dev_last_day"); !ok {
		return p, store.ErrBadDoc
	}
	if p.DevPrevDay, ok = stringField(m, "dev_prev_day"); !ok {
		return p, store.ErrBadDoc
	}
	if p.ExpireAt, ok = timeField(m, "expire_at"); !ok {
		return p, store.ErrBadDoc
	}
	return p, nil
}

type tx struct {
	parent      *Store
	transaction *firestore.Transaction
	wrote       bool
}

func (t *tx) Job(id string) (store.Job, bool, error) {
	if t.wrote {
		return store.Job{}, false, store.ErrReadAfterWrite
	}
	snap, err := t.transaction.Get(t.parent.client.Collection("jobs").Doc(id))
	if status.Code(err) == codes.NotFound {
		return store.Job{}, false, nil
	}
	if err != nil {
		return store.Job{}, false, err
	}
	j, err := readJob(id, snap.Data())
	return j, err == nil, err
}

func (t *tx) Project(id string) (store.Project, bool, error) {
	if t.wrote {
		return store.Project{}, false, store.ErrReadAfterWrite
	}
	snap, err := t.transaction.Get(t.parent.client.Collection("projects").Doc(id))
	if status.Code(err) == codes.NotFound {
		return store.Project{}, false, nil
	}
	if err != nil {
		return store.Project{}, false, err
	}
	p, err := readProject(id, snap.Data())
	return p, err == nil, err
}

func (t *tx) PutJob(j store.Job) error {
	t.wrote = true
	return t.transaction.Set(t.parent.client.Collection("jobs").Doc(j.ID), jobMap(j))
}

func (t *tx) PutProject(p store.Project) error {
	t.wrote = true
	return t.transaction.Set(t.parent.client.Collection("projects").Doc(p.ID), projectMap(p))
}

func (t *tx) Launch() (string, string, error) {
	if t.wrote {
		return "", "", store.ErrReadAfterWrite
	}
	snap, err := t.transaction.Get(t.parent.client.Collection("meta").Doc("launch"))
	if status.Code(err) == codes.NotFound {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	m := snap.Data()
	if !fields(m, "first_day", "developer_first_day") {
		return "", "", store.ErrBadDoc
	}
	ci, ok := stringField(m, "first_day")
	if !ok {
		return "", "", store.ErrBadDoc
	}
	dev, ok := stringField(m, "developer_first_day")
	if !ok {
		return "", "", store.ErrBadDoc
	}
	return ci, dev, nil
}

func (t *tx) PutLaunch(ci, developer string) error {
	t.wrote = true
	return t.transaction.Set(t.parent.client.Collection("meta").Doc("launch"), map[string]interface{}{"first_day": ci, "developer_first_day": developer})
}

func (t *tx) Checkpoint() (store.Checkpoint, bool, error) {
	if t.wrote {
		return store.Checkpoint{}, false, store.ErrReadAfterWrite
	}
	snap, err := t.transaction.Get(t.parent.client.Collection(checkpointsCollection).Doc("totals"))
	if status.Code(err) == codes.NotFound {
		return store.Checkpoint{}, false, nil
	}
	if err != nil {
		return store.Checkpoint{}, false, err
	}
	cp, err := readCheckpoint(snap.Data())
	return cp, err == nil, err
}

func (t *tx) Day(date string) (store.Day, bool, error) {
	if t.wrote {
		return store.Day{}, false, store.ErrReadAfterWrite
	}
	snap, err := t.transaction.Get(t.parent.client.Collection(daysCollection).Doc(date))
	if status.Code(err) == codes.NotFound {
		return store.Day{}, false, nil
	}
	if err != nil {
		return store.Day{}, false, err
	}
	d, err := readDay(date, snap.Data())
	return d, err == nil, err
}

func (t *tx) HasDay(from, to string) (bool, error) {
	if t.wrote {
		return false, store.ErrReadAfterWrite
	}
	q := t.parent.client.Collection(daysCollection).OrderBy(firestore.DocumentID, firestore.Asc).StartAt(from).EndAt(to).Limit(1)
	docs, err := t.transaction.Documents(q).GetAll()
	return len(docs) > 0, err
}

func (t *tx) PutDay(d store.Day) error {
	t.wrote = true
	return t.transaction.Create(t.parent.client.Collection(daysCollection).Doc(d.Date), dayMap(d))
}

func (t *tx) PutCheckpoint(cp store.Checkpoint) error {
	t.wrote = true
	return t.transaction.Set(t.parent.client.Collection(checkpointsCollection).Doc("totals"), checkpointMap(cp))
}

func (s *Store) Update(ctx context.Context, fn func(store.Tx) error) error {
	if s.gate != nil {
		// The emulator can deadlock while upgrading concurrent transaction locks.
		select {
		case s.gate <- struct{}{}:
			defer func() { <-s.gate }()
		case <-ctx.Done():
			return store.ErrUnavailable
		}
	}
	return class(s.client.RunTransaction(ctx, func(_ context.Context, t *firestore.Transaction) error { return fn(&tx{parent: s, transaction: t}) }))
}

func (s *Store) query(f store.Filter) (firestore.Query, error) {
	if len(f.Days) == 0 || len(f.Days) > 30 || (f.Source != store.CI && f.Source != store.Developer) {
		return firestore.Query{}, store.ErrBadDoc
	}
	q := s.client.Collection("jobs").Where("source", "==", string(f.Source)).Where("day", "in", f.Days)
	if f.PKey != "" {
		q = q.Where("pkey", "==", f.PKey)
	} else {
		q = q.Where("established", "in", []bool{true, false})
	}
	return q, nil
}

func (s *Store) FirstDay(ctx context.Context, source store.Source, from, to string) (string, bool, error) {
	if (source != store.CI && source != store.Developer) || !store.ValidDate(from) || !store.ValidDate(to) || from > to {
		return "", false, store.ErrBadDoc
	}
	first := ""
	for _, established := range []bool{true, false} {
		q := s.client.Collection("jobs").Where("established", "==", established).Where("source", "==", string(source)).
			Where("day", ">=", from).Where("day", "<=", to).OrderBy("day", firestore.Asc).Limit(1).Select("day")
		docs, err := q.Documents(ctx).GetAll()
		if err != nil {
			return "", false, class(err)
		}
		if len(docs) > 0 {
			day, _ := docs[0].Data()["day"].(string)
			if first == "" || day < first {
				first = day
			}
		}
	}
	return first, first != "", nil
}

func aggIn(ctx context.Context, q firestore.Query, names []string, tx *firestore.Transaction) (map[string]interface{}, error) {
	a := q.NewAggregationQuery().WithCount("jobs")
	for _, n := range names {
		a = a.WithSum(n, n)
	}
	if tx != nil {
		a = a.Transaction(tx)
	}
	r, err := a.Get(ctx)
	if err != nil {
		return nil, err
	}
	return r.Data(), nil
}

func agg(ctx context.Context, q firestore.Query, names []string) (map[string]interface{}, error) {
	m, err := aggIn(ctx, q, names, nil)
	return m, class(err)
}

func maximum(ctx context.Context, tx *firestore.Transaction, q firestore.Query, name string) (int64, error) {
	docs, err := tx.Documents(q.OrderBy(name, firestore.Desc).Limit(1)).GetAll()
	if err != nil {
		return 0, err
	}
	if len(docs) == 0 {
		return 0, nil
	}
	v, ok := intField(docs[0].Data(), name)
	if !ok {
		return 0, store.ErrBadDoc
	}
	return v, nil
}

func addCount(a, b int64) (int64, error) {
	const max = int64(^uint64(0) >> 1)
	if a < 0 || b < 0 || a > max-b {
		return 0, store.ErrBadDoc
	}
	return a + b, nil
}

func (s *Store) Aggregate(ctx context.Context, f store.Filter) (store.Agg, error) {
	if _, err := s.query(f); err != nil {
		return store.Agg{}, err
	}
	var result store.Agg
	err := s.client.RunTransaction(ctx, func(txCtx context.Context, tx *firestore.Transaction) error {
		result = store.Agg{}
		for start := 0; start < len(f.Days); start += 15 {
			end := min(start+15, len(f.Days))
			part := f
			part.Days = f.Days[start:end]
			value, err := s.aggregateChunk(txCtx, tx, part)
			if err != nil {
				return err
			}
			targets := []*int64{&result.Jobs, &result.JobsSkipping, &result.Counters.Checks, &result.Counters.Skipped, &result.Counters.SkippedUnknown, &result.Counters.SavedMS, &result.Counters.OverheadMS, &result.Counters.InputsChecked}
			values := []int64{value.Jobs, value.JobsSkipping, value.Counters.Checks, value.Counters.Skipped, value.Counters.SkippedUnknown, value.Counters.SavedMS, value.Counters.OverheadMS, value.Counters.InputsChecked}
			for i := range targets {
				*targets[i], err = addCount(*targets[i], values[i])
				if err != nil {
					return err
				}
			}
			if err := store.AddTimed(&result.Timed, value.Timed); err != nil {
				return err
			}
			result.Counters.LargestSavedMS = max(result.Counters.LargestSavedMS, value.Counters.LargestSavedMS)
			result.Counters.LongestUnchangedS = max(result.Counters.LongestUnchangedS, value.Counters.LongestUnchangedS)
		}
		return nil
	}, firestore.ReadOnly)
	if err != nil {
		return store.Agg{}, class(err)
	}
	return result, nil
}

// firstSums and secondSums are the two SUM groups aggregateChunk reads (the job
// count rides along with each). Firestore needs a covering composite index for
// each SUM group, and indexes.json declares one for each of these two. Sums
// reads the groups whole, not just the two fields it needs, so it needs no index
// of its own. A new combination of summed fields would need a new index: see
// TestIndexesCoverQueryShapes and TestSumGroupsAreIndexed.
var (
	firstSums  = []string{"checks", "skipped", "skipped_unknown", "saved_ms"}
	secondSums = []string{"overhead_ms", "inputs_checked"}
)

// Sums runs the query Aggregate runs, in one read-only transaction over the
// same 15-day chunks, but reads only the three sums a badge shows: the job count
// and saved_ms come from the first SUM group and overhead_ms from the second. A
// 30-day read is four aggregation queries, where Aggregate makes ten reads (six
// aggregation queries and four document queries).
func (s *Store) Sums(ctx context.Context, f store.Filter) (store.Sums, error) {
	if f.PKey == "" {
		return store.Sums{}, store.ErrBadDoc
	}
	if _, err := s.query(f); err != nil {
		return store.Sums{}, err
	}
	var result store.Sums
	err := s.client.RunTransaction(ctx, func(txCtx context.Context, tx *firestore.Transaction) error {
		result = store.Sums{}
		for start := 0; start < len(f.Days); start += 15 {
			end := min(start+15, len(f.Days))
			part := f
			part.Days = f.Days[start:end]
			value, err := s.sumsChunk(txCtx, tx, part)
			if err != nil {
				return err
			}
			targets := []*int64{&result.Jobs, &result.SavedMS, &result.OverheadMS}
			values := []int64{value.Jobs, value.SavedMS, value.OverheadMS}
			for i := range targets {
				*targets[i], err = addCount(*targets[i], values[i])
				if err != nil {
					return err
				}
			}
		}
		return nil
	}, firestore.ReadOnly)
	if err != nil {
		return store.Sums{}, class(err)
	}
	return result, nil
}

func (s *Store) sumsChunk(ctx context.Context, tx *firestore.Transaction, f store.Filter) (store.Sums, error) {
	q, err := s.query(f)
	if err != nil {
		return store.Sums{}, err
	}
	first, err := aggIn(ctx, q, firstSums, tx)
	if err != nil {
		return store.Sums{}, err
	}
	second, err := aggIn(ctx, q, secondSums, tx)
	if err != nil {
		return store.Sums{}, err
	}
	var out store.Sums
	var ok bool
	if out.Jobs, ok = intField(first, "jobs"); !ok {
		return store.Sums{}, store.ErrBadDoc
	}
	if out.SavedMS, ok = intField(first, "saved_ms"); !ok {
		return store.Sums{}, store.ErrBadDoc
	}
	if out.OverheadMS, ok = intField(second, "overhead_ms"); !ok {
		return store.Sums{}, store.ErrBadDoc
	}
	return out, nil
}

func countSkipping(ctx context.Context, tx *firestore.Transaction, q firestore.Query) (int64, error) {
	m, err := aggIn(ctx, q.Where("skipped", ">", int64(0)), nil, tx)
	if err != nil {
		return 0, err
	}
	n, ok := intField(m, "jobs")
	if !ok {
		return 0, store.ErrBadDoc
	}
	return n, nil
}

// All readers share a read-only transaction. Join even on failure: returning
// from the transaction callback while a stream is open can end its snapshot.
func readTogether(ctx context.Context, reads ...func(context.Context) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	for _, read := range reads {
		wg.Go(func() {
			// The request's panic boundary runs on the caller, not this goroutine.
			defer func() {
				if recover() != nil {
					cancel(store.ErrUnavailable)
				}
			}()
			if err := read(ctx); err != nil {
				cancel(err)
			}
		})
	}
	wg.Wait()
	return context.Cause(ctx)
}

func (s *Store) skippingInChunk(ctx context.Context, tx *firestore.Transaction, f store.Filter, q firestore.Query) (int64, error) {
	// Only the skipping count has a fourth filter. At 15 days, expanding both
	// booleans would yield 120 filters. Keep the sums and maxima on the full chunk.
	if f.PKey != "" || len(f.Days) <= 12 {
		return countSkipping(ctx, tx, q)
	}
	var total int64
	for _, days := range [][]string{f.Days[:12], f.Days[12:]} {
		part := f
		part.Days = days
		subquery, err := s.query(part)
		if err != nil {
			return 0, err
		}
		n, err := countSkipping(ctx, tx, subquery)
		if err != nil {
			return 0, err
		}
		total, err = addCount(total, n)
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}

func timingSums(ctx context.Context, tx *firestore.Transaction, q firestore.Query, names []string, targets ...*int64) error {
	a := q.NewAggregationQuery()
	for _, name := range names {
		a = a.WithSum(name, name)
	}
	r, err := a.Transaction(tx).Get(ctx)
	if err != nil {
		return err
	}
	data := r.Data()
	for i, name := range names {
		value, ok := intField(data, name)
		if !ok {
			return store.ErrBadDoc
		}
		*targets[i] = value
	}
	return nil
}

func (s *Store) aggregateChunk(ctx context.Context, tx *firestore.Transaction, f store.Filter) (store.Agg, error) {
	q, err := s.query(f)
	if err != nil {
		return store.Agg{}, err
	}
	// The live days can contain tens of thousands of jobs. Overlap the
	// independent index scans, never the chunks or the checkpoint writes.
	var out store.Agg
	var first, second map[string]interface{}
	reads := []func(context.Context) error{
		func(ctx context.Context) error {
			var err error
			first, err = aggIn(ctx, q, firstSums, tx)
			return err
		},
		func(ctx context.Context) error {
			var err error
			second, err = aggIn(ctx, q, secondSums, tx)
			return err
		},
		func(ctx context.Context) error {
			var err error
			out.JobsSkipping, err = s.skippingInChunk(ctx, tx, f, q)
			return err
		},
		// Document iterators use the transaction's own deadline.
		func(ctx context.Context) error {
			var err error
			out.Counters.LargestSavedMS, err = maximum(ctx, tx, q, "largest_saved_ms")
			return err
		},
		func(ctx context.Context) error {
			var err error
			out.Counters.LongestUnchangedS, err = maximum(ctx, tx, q, "longest_unchanged_s")
			return err
		},
	}
	if f.Source == store.CI && f.PKey == "" {
		t := &out.Timed
		reads = append(reads, func(ctx context.Context) error {
			return timingSums(ctx, tx, q, timedNames, &t.Jobs, &t.Checks, &t.SavedMS, &t.OverheadMS, &t.BaselineMS)
		}, func(ctx context.Context) error {
			return timingSums(ctx, tx, q, workNames, &t.Work.Jobs, &t.Work.BaselineMS, &t.Work.WorkMS)
		})
	}
	if err := readTogether(ctx, reads...); err != nil {
		return store.Agg{}, err
	}
	var ok bool
	if out.Jobs, ok = intField(first, "jobs"); !ok {
		return store.Agg{}, store.ErrBadDoc
	}
	values := []struct {
		target *int64
		m      map[string]interface{}
		name   string
	}{{&out.Counters.Checks, first, "checks"}, {&out.Counters.Skipped, first, "skipped"}, {&out.Counters.SkippedUnknown, first, "skipped_unknown"}, {&out.Counters.SavedMS, first, "saved_ms"}, {&out.Counters.OverheadMS, second, "overhead_ms"}, {&out.Counters.InputsChecked, second, "inputs_checked"}}
	for _, v := range values {
		if *v.target, ok = intField(v.m, v.name); !ok {
			return out, store.ErrBadDoc
		}
	}
	if f.Source == store.CI && f.PKey == "" && !store.ValidTimed(out.Timed, out) {
		return store.Agg{}, store.ErrBadDoc
	}
	return out, nil
}

func (s *Store) HasProject(ctx context.Context, id string) (bool, error) {
	snap, err := s.client.Collection("projects").Doc(id).Get(ctx)
	if status.Code(err) == codes.NotFound {
		return false, nil
	}
	if err != nil {
		return false, class(err)
	}
	return snap.Exists(), nil
}

func (s *Store) ProjectsSince(ctx context.Context, from string) (int64, error) {
	q := s.client.Collection("projects").Where("last_day", ">=", from)
	m, err := agg(ctx, q, nil)
	if err != nil {
		return 0, err
	}
	n, ok := intField(m, "jobs")
	if !ok {
		return 0, store.ErrBadDoc
	}
	return n, nil
}

func dayMap(d store.Day) map[string]interface{} {
	m := counterMap(d.CI.Counters)
	m["jobs"] = d.CI.Jobs
	m["jobs_skipping"] = d.CI.JobsSkipping
	m["developer"] = counterMap(d.Dev)
	putTimed(m, d.CI.Timed)
	return m
}

func decodeDay(id string, m map[string]interface{}) (store.Day, error) {
	d := store.Day{Date: id}
	var ok bool
	if d.CI.Jobs, ok = intField(m, "jobs"); !ok {
		return d, store.ErrBadDoc
	}
	if d.CI.JobsSkipping, ok = intField(m, "jobs_skipping"); !ok {
		return d, store.ErrBadDoc
	}
	var err error
	d.CI.Counters, err = counters(m)
	if err != nil {
		return d, err
	}
	dev, ok := m["developer"].(map[string]interface{})
	if !ok || !fields(dev, counterNames...) {
		return d, store.ErrBadDoc
	}
	d.Dev, err = counters(dev)
	if err != nil {
		return d, err
	}
	d.CI.Timed, err = readTimed(m)
	if err != nil || !store.ValidTimed(d.CI.Timed, d.CI) {
		return d, store.ErrBadDoc
	}
	return d, nil
}

func readDay(id string, m map[string]interface{}) (store.Day, error) {
	names := append([]string{"jobs", "jobs_skipping", "developer"}, counterNames...)
	if !store.ValidDate(id) || !fieldsWithTimed(m, names) {
		return store.Day{}, store.ErrBadDoc
	}
	return decodeDay(id, m)
}

func checkpointMap(cp store.Checkpoint) map[string]interface{} {
	m := dayMap(store.Day{CI: cp.CI, Dev: cp.Dev})
	m["v"], m["through"], m["folded"] = int64(2), cp.Through, cp.Folded
	m["unverified"], m["unverified_through"] = cp.Unverified, cp.UnverifiedThrough
	return m
}

func readCheckpoint(m map[string]interface{}) (store.Checkpoint, error) {
	names := append([]string{"v", "through", "folded", "unverified", "unverified_through", "jobs", "jobs_skipping", "developer"}, counterNames...)
	if !fieldsWithTimed(m, names) {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	version, ok := intField(m, "v")
	if !ok || version != 2 {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	through, ok := stringField(m, "through")
	if !ok || !store.ValidDate(through) {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	folded, ok := intField(m, "folded")
	if !ok || folded < 0 {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	unverified, ok := intField(m, "unverified")
	if !ok {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	unverifiedThrough, ok := stringField(m, "unverified_through")
	if !ok {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	d, err := decodeDay(through, m)
	if err != nil {
		return store.Checkpoint{}, err
	}
	cp := store.Checkpoint{Through: through, Folded: folded, Unverified: unverified, UnverifiedThrough: unverifiedThrough, CI: d.CI, Dev: d.Dev}
	if !store.ValidCheckpointFields(cp) {
		return store.Checkpoint{}, store.ErrBadDoc
	}
	return cp, nil
}

func (s *Store) Checkpoint(ctx context.Context) (store.Checkpoint, bool, error) {
	snap, err := s.client.Collection(checkpointsCollection).Doc("totals").Get(ctx)
	if status.Code(err) == codes.NotFound {
		return store.Checkpoint{}, false, nil
	}
	if err != nil {
		return store.Checkpoint{}, false, class(err)
	}
	cp, err := readCheckpoint(snap.Data())
	return cp, err == nil, err
}

func (s *Store) Days(ctx context.Context, from, to string) ([]store.Day, error) {
	if !store.ValidRange(from, to) {
		return nil, store.ErrBadDoc
	}
	q := s.client.Collection(daysCollection).OrderBy(firestore.DocumentID, firestore.Asc).StartAt(from).EndAt(to).Limit(30)
	docs, err := q.Documents(ctx).GetAll()
	if err != nil {
		return nil, class(err)
	}
	out := make([]store.Day, 0, len(docs))
	for _, doc := range docs {
		d, err := readDay(doc.Ref.ID, doc.Data())
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *Store) Launch(ctx context.Context) (string, string, error) {
	snap, err := s.client.Collection("meta").Doc("launch").Get(ctx)
	if status.Code(err) == codes.NotFound {
		return "", "", nil
	}
	if err != nil {
		return "", "", class(err)
	}
	m := snap.Data()
	if !fields(m, "first_day", "developer_first_day") {
		return "", "", store.ErrBadDoc
	}
	a, ok := stringField(m, "first_day")
	if !ok {
		return "", "", store.ErrBadDoc
	}
	b, ok := stringField(m, "developer_first_day")
	if !ok {
		return "", "", store.ErrBadDoc
	}
	return a, b, nil
}

func (s *Store) MarkLaunch(ctx context.Context, source store.Source, day string) error {
	ref := s.client.Collection("meta").Doc("launch")
	return class(s.client.RunTransaction(ctx, func(_ context.Context, t *firestore.Transaction) error {
		snap, err := t.Get(ref)
		m := map[string]interface{}{"first_day": "", "developer_first_day": ""}
		if err == nil {
			m = snap.Data()
			if !fields(m, "first_day", "developer_first_day") {
				return store.ErrBadDoc
			}
		} else if status.Code(err) != codes.NotFound {
			return err
		}
		name := "first_day"
		if source == store.Developer {
			name = "developer_first_day"
		}
		value, ok := m[name].(string)
		if !ok {
			return store.ErrBadDoc
		}
		if value == "" {
			m[name] = day
			return t.Set(ref, m)
		}
		return nil
	}))
}

func (s *Store) deleteSnapshots(ctx context.Context, docs []*firestore.DocumentSnapshot) error {
	batch := s.client.Batch()
	for _, doc := range docs {
		// A report ID can be deleted and reused after the query. Never delete a replacement.
		batch.Delete(doc.Ref, firestore.LastUpdateTime(doc.UpdateTime))
	}
	_, err := batch.Commit(ctx)
	return class(err)
}

func (s *Store) DeleteProject(ctx context.Context, id string, max int) (int64, bool, error) {
	if max <= 0 {
		return 0, false, store.ErrBadDoc
	}
	docs, err := s.client.Collection("jobs").Where("pkey", "==", id).Limit(max + 1).Documents(ctx).GetAll()
	if err != nil {
		return 0, false, class(err)
	}
	complete := len(docs) <= max
	if !complete {
		docs = docs[:max]
	}
	var deleted int64
	for start := 0; start < len(docs); start += 400 {
		end := start + 400
		if end > len(docs) {
			end = len(docs)
		}
		if err := s.deleteSnapshots(ctx, docs[start:end]); err != nil {
			return deleted, false, err
		}
		deleted += int64(end - start)
	}
	if !complete {
		return deleted, false, nil
	}
	ref := s.client.Collection("projects").Doc(id)
	err = s.client.RunTransaction(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		complete = false
		_, err := tx.Get(ref)
		exists := err == nil
		if err != nil && status.Code(err) != codes.NotFound {
			return err
		}
		remaining, err := tx.Documents(s.client.Collection("jobs").Where("pkey", "==", id).Limit(1)).GetAll()
		if err != nil {
			return err
		}
		if len(remaining) != 0 {
			return nil
		}
		if exists {
			if err := tx.Delete(ref); err != nil {
				return err
			}
		}
		complete = true
		return nil
	})
	if err != nil {
		return deleted, false, class(err)
	}
	return deleted, complete, nil
}
