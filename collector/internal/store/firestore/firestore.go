package firestorestore

import (
	"context"
	"errors"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

type Store struct {
	client *firestore.Client
	gate   chan struct{}
}

func New(client *firestore.Client) *Store {
	return &Store{client: client, gate: make(chan struct{}, 1)}
}
func class(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrReadAfterWrite) || errors.Is(err, store.ErrBadDoc) || errors.Is(err, store.ErrExists) {
		return err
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

var counterNames = []string{"checks", "skipped", "skipped_unknown", "saved_ms", "overhead_ms", "largest_saved_ms", "longest_unchanged_s", "inputs_checked"}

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
	return m
}
func projectMap(p store.Project) map[string]interface{} {
	return map[string]interface{}{"last_day": p.LastDay, "prev_day": p.PrevDay, "dev_last_day": p.DevLastDay, "dev_prev_day": p.DevPrevDay, "expire_at": p.ExpireAt}
}
func readJob(id string, m map[string]interface{}) (store.Job, error) {
	names := append([]string{"pkey", "source", "day", "established", "seq", "accepted_at", "expire_at"}, counterNames...)
	if !fields(m, names...) {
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
	return j, err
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
func (s *Store) Update(ctx context.Context, fn func(store.Tx) error) error {
	// Serialize local transactions to avoid emulator lock-upgrade deadlocks.
	// Other instances still rely on Firestore's transaction conflict handling.
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return store.ErrUnavailable
	}
	return class(s.client.RunTransaction(ctx, func(_ context.Context, t *firestore.Transaction) error { return fn(&tx{parent: s, transaction: t}) }))
}

func (s *Store) query(f store.Filter) (firestore.Query, error) {
	if len(f.Days) == 0 || len(f.Days) > 30 || (f.PKey == "" && !f.Established) || (f.Source != store.CI && f.Source != store.Developer) {
		return firestore.Query{}, store.ErrBadDoc
	}
	q := s.client.Collection("jobs").Where("source", "==", string(f.Source)).Where("day", "in", f.Days)
	if f.PKey != "" {
		q = q.Where("pkey", "==", f.PKey)
	}
	if f.Established {
		q = q.Where("established", "==", true)
	}
	return q, nil
}
func agg(ctx context.Context, q firestore.Query, names []string) (map[string]interface{}, error) {
	a := q.NewAggregationQuery().WithCount("jobs")
	for _, n := range names {
		a = a.WithSum(n, n)
	}
	r, err := a.Get(ctx)
	if err != nil {
		return nil, class(err)
	}
	return r.Data(), nil
}
func (s *Store) Count(ctx context.Context, f store.Filter) (int64, error) {
	if len(f.Days) > 30 {
		return 0, store.ErrBadDoc
	}
	if len(f.Days) > 15 {
		left, right := f, f
		left.Days, right.Days = f.Days[:15], f.Days[15:]
		a, err := s.Count(ctx, left)
		if err != nil {
			return 0, err
		}
		b, err := s.Count(ctx, right)
		if err != nil {
			return 0, err
		}
		return addCount(a, b)
	}
	q, err := s.query(f)
	if err != nil {
		return 0, err
	}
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
func maximum(ctx context.Context, q firestore.Query, name string) (int64, error) {
	docs, err := q.OrderBy(name, firestore.Desc).Limit(1).Documents(ctx).GetAll()
	if err != nil {
		return 0, class(err)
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
	if len(f.Days) > 30 {
		return store.Agg{}, store.ErrBadDoc
	}
	if len(f.Days) > 15 {
		left, right := f, f
		left.Days, right.Days = f.Days[:15], f.Days[15:]
		a, err := s.Aggregate(ctx, left)
		if err != nil {
			return store.Agg{}, err
		}
		b, err := s.Aggregate(ctx, right)
		if err != nil {
			return store.Agg{}, err
		}
		av := []*int64{&a.Jobs, &a.JobsSkipping, &a.Counters.Checks, &a.Counters.Skipped, &a.Counters.SkippedUnknown, &a.Counters.SavedMS, &a.Counters.OverheadMS, &a.Counters.InputsChecked}
		bv := []int64{b.Jobs, b.JobsSkipping, b.Counters.Checks, b.Counters.Skipped, b.Counters.SkippedUnknown, b.Counters.SavedMS, b.Counters.OverheadMS, b.Counters.InputsChecked}
		for i := range av {
			*av[i], err = addCount(*av[i], bv[i])
			if err != nil {
				return store.Agg{}, err
			}
		}
		if b.Counters.LargestSavedMS > a.Counters.LargestSavedMS {
			a.Counters.LargestSavedMS = b.Counters.LargestSavedMS
		}
		if b.Counters.LongestUnchangedS > a.Counters.LongestUnchangedS {
			a.Counters.LongestUnchangedS = b.Counters.LongestUnchangedS
		}
		return a, nil
	}
	q, err := s.query(f)
	if err != nil {
		return store.Agg{}, err
	}
	first, err := agg(ctx, q, []string{"checks", "skipped", "skipped_unknown", "saved_ms"})
	if err != nil {
		return store.Agg{}, err
	}
	second, err := agg(ctx, q, []string{"overhead_ms", "inputs_checked"})
	if err != nil {
		return store.Agg{}, err
	}
	skipping, err := agg(ctx, q.Where("skipped", ">", int64(0)), nil)
	if err != nil {
		return store.Agg{}, err
	}
	var out store.Agg
	var ok bool
	if out.Jobs, ok = intField(first, "jobs"); !ok {
		return out, store.ErrBadDoc
	}
	if out.JobsSkipping, ok = intField(skipping, "jobs"); !ok {
		return out, store.ErrBadDoc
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
	if out.Counters.LargestSavedMS, err = maximum(ctx, q, "largest_saved_ms"); err != nil {
		return out, err
	}
	if out.Counters.LongestUnchangedS, err = maximum(ctx, q, "longest_unchanged_s"); err != nil {
		return out, err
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
	q := s.client.Collection("projects").Where("prev_day", ">=", from)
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
	return m
}
func (s *Store) Days(ctx context.Context) ([]store.Day, error) {
	docs, err := s.client.Collection("days").OrderBy(firestore.DocumentID, firestore.Asc).Documents(ctx).GetAll()
	if err != nil {
		return nil, class(err)
	}
	out := make([]store.Day, 0, len(docs))
	for _, doc := range docs {
		m := doc.Data()
		names := append([]string{"jobs", "jobs_skipping", "developer"}, counterNames...)
		if !fields(m, names...) {
			return nil, store.ErrBadDoc
		}
		d := store.Day{Date: doc.Ref.ID}
		var ok bool
		if d.CI.Jobs, ok = intField(m, "jobs"); !ok {
			return nil, store.ErrBadDoc
		}
		if d.CI.JobsSkipping, ok = intField(m, "jobs_skipping"); !ok {
			return nil, store.ErrBadDoc
		}
		d.CI.Counters, err = counters(m)
		if err != nil {
			return nil, err
		}
		dev, ok := m["developer"].(map[string]interface{})
		if !ok || !fields(dev, counterNames...) {
			return nil, store.ErrBadDoc
		}
		d.Dev, err = counters(dev)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}
func (s *Store) CreateDay(ctx context.Context, d store.Day) error {
	_, err := s.client.Collection("days").Doc(d.Date).Create(ctx, dayMap(d))
	if status.Code(err) == codes.AlreadyExists {
		return store.ErrExists
	}
	return class(err)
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
