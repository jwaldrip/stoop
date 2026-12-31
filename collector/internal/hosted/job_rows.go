package hosted

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
)

// Matrix jobs publish independently. Keep the shared index off their write
// path: a reader overlays the tail on a complete snapshot of this generation.
const (
	jobIndexVersion = 1
	jobIndexRefresh = 256
	// sort_key starts with the server's receipt second, before the transaction
	// commits. Include in-flight reports, including those from v1 collectors.
	jobIndexOverlap = 120
)

type jobIndex struct {
	Version int64  `firestore:"version"`
	ID      string `firestore:"id"`
	Blocks  int64  `firestore:"blocks"`
	Through int64  `firestore:"through"`
}

func (i *jobIndex) current() bool {
	return i != nil && i.Version == jobIndexVersion && generationPattern.MatchString(i.ID) && i.Blocks > 0 && i.Through > 0
}

type indexedJob struct {
	Record  JobRecord
	Expires int64
	// Gob omits pointers to scalar zero values. Neither zero may come back
	// as an unknown measurement when a hot row leaves the overlay.
	ZeroRate, ZeroRunnerMS bool
}

func (r indexedJob) blockKey() string { return fmt.Sprintf("%016d-%s", r.Expires, r.Record.ID) }
func (r indexedJob) deadline() int64  { return r.Expires }

// Check the generation even for an empty detail selection or a cache hit.
// A GitLab name may now belong to a different tenant, even if the old
// project itself has not changed since the viewer was authorized.
func (s *firestoreStore) currentProject(tx *firestore.Transaction, project Project, now time.Time) (projectDoc, error) {
	d, ok, err := s.projectDoc(tx, project.Tenant)
	if err != nil {
		return projectDoc{}, err
	}
	if !ok || !d.live(now) || d.Generation != project.Generation {
		return projectDoc{}, ErrNotFound
	}
	if d.named() {
		holder, ok, err := s.name(tx, hostNameHash(d.Source))
		if err != nil {
			return projectDoc{}, err
		}
		if !ok || !holder.ExpireAt.After(now) || holder.ID != projectID(d.Tenant) {
			return projectDoc{}, ErrNotFound
		}
	}
	return d, nil
}

// Project individual fields in Firestore. Selecting record would fetch every
// command on a cold read and on the legacy Jobs path.
func (s *firestoreStore) jobSummaries(project Project) firestore.Query {
	return s.runs(projectID(project.Tenant), project.Generation).Select("expire_at", "record.run", "record.pipeline_id", "record.job",
		"record.shard", "record.seq", "record.sha", "record.ref", "record.totals", "record.reported", "record.updated_at",
		"record.started_at", "record.ref_kind", "record.pr", "record.comparison", "record.rate", "record.facts", "record.listed")
}

func (s *firestoreStore) readJobIndex(tx *firestore.Transaction, d projectDoc, now int64) ([]indexedJob, []*firestore.DocumentRef, bool, error) {
	if !d.Index.current() || d.Index.Through > d.ReadTime.Unix() {
		return nil, nil, false, nil
	}
	it := tx.Documents(s.indexBlocks(projectID(d.Tenant), d.Generation, d.Index.ID))
	defer it.Stop()
	var rows []indexedJob
	var blocks []*firestore.DocumentRef
	for {
		snap, err := it.Next()
		if err == iterator.Done {
			// TTL deletion of one block must never look like a shorter history.
			if int64(len(blocks)) != d.Index.Blocks {
				return nil, blocks, false, nil
			}
			return rows, blocks, true, nil
		}
		if err != nil {
			return nil, nil, false, err
		}
		blocks = append(blocks, snap.Ref)
		entries, err := decodeBlock[indexedJob](snap)
		if err != nil || len(entries) == 0 {
			return nil, blocks, false, nil
		}
		for i := range entries {
			e := &entries[i]
			if e.Expires <= now {
				continue
			}
			if e.ZeroRate {
				e.Record.Rate = new(int64)
			}
			if e.ZeroRunnerMS {
				e.Record.Facts.Jobs.RunnerMS = new(int64)
			}
			rows = append(rows, *e)
		}
	}
}

// A repeated job replaces its entire cumulative row, never adds to it. The
// overlap also returns unchanged rows; count real changes, not query results,
// when deciding whether to rewrite the projection.
func (s *firestoreStore) projectJobs(tx *firestore.Transaction, d projectDoc, rows []indexedJob, warm bool, now time.Time) ([]indexedJob, bool, error) {
	q := s.jobSummaries(d.Project)
	var byID map[string]int
	if warm {
		q = q.Where("sort_key", ">=", fmt.Sprintf("%016d-", d.Index.Through-jobIndexOverlap))
		byID = make(map[string]int, len(rows))
		for i := range rows {
			byID[rows[i].Record.ID] = i
		}
	}
	it := tx.Documents(q)
	defer it.Stop()
	changes := 0
	for {
		snap, err := it.Next()
		if err == iterator.Done {
			return rows, !warm || changes >= jobIndexRefresh, nil
		}
		if err != nil {
			return nil, false, err
		}
		var row jobDoc
		if err := snap.DataTo(&row); err != nil {
			return nil, false, err
		}
		if !row.ExpireAt.After(now) {
			continue
		}
		row.Record.ID = snap.Ref.ID
		entry := indexedJob{Record: row.Record, Expires: row.ExpireAt.UnixMicro()}
		if i, found := byID[row.Record.ID]; found {
			if rows[i].Record.Seq == row.Record.Seq {
				continue
			}
			rows[i] = entry
		} else {
			rows = append(rows, entry)
		}
		changes++
	}
}

func (s *firestoreStore) installJobIndex(ctx context.Context, d projectDoc, rows []indexedJob, old []*firestore.DocumentRef) error {
	id, err := newGeneration()
	if err != nil {
		return err
	}
	// Group similar expiries so TTL deletion seldom takes live rows with it.
	slices.SortFunc(rows, func(a, b indexedJob) int { return cmp.Compare(a.Expires, b.Expires) })
	for i := range rows {
		r := &rows[i]
		r.ZeroRate = r.Record.Rate != nil && *r.Record.Rate == 0
		f := r.Record.Facts
		r.ZeroRunnerMS = f != nil && f.Jobs != nil && f.Jobs.RunnerMS != nil && *f.Jobs.RunnerMS == 0
	}
	tenant := projectID(d.Tenant)
	blocks := s.indexBlocks(tenant, d.Generation, id)
	err = installBlocks(ctx, s.client, blocks, rows, func(batch *firestore.WriteBatch, count int64) {
		marker := jobIndex{Version: jobIndexVersion, ID: id, Blocks: count, Through: d.ReadTime.Unix()}
		batch.Update(s.repoRef(tenant), []firestore.Update{{Path: "job_index", Value: marker}}, firestore.LastUpdateTime(d.UpdateTime))
	})
	if err != nil {
		return err
	}
	// Only the winner of the swap can retire the previous namespace. Staged
	// blocks from an interrupted or losing rebuild have their own TTL.
	for refs := range slices.Chunk(old, 256) {
		batch := s.client.Batch()
		for _, ref := range refs {
			batch.Delete(ref)
		}
		if _, err := batch.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *firestoreStore) Rows(ctx context.Context, project Project) ([]JobRecord, error) {
	var d projectDoc
	var rows []indexedJob
	var old []*firestore.DocumentRef
	var rebuild bool
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		now := time.Now()
		var err error
		d, err = s.currentProject(tx, project, now)
		if err != nil {
			return err
		}
		var warm bool
		rows, old, warm, err = s.readJobIndex(tx, d, now.UnixMicro())
		if err != nil {
			return err
		}
		rows, rebuild, err = s.projectJobs(tx, d, rows, warm, now)
		return err
	}, firestore.ReadOnly)
	if err != nil {
		return nil, err
	}
	if rebuild && len(rows) != 0 {
		// The read snapshot is authoritative even if the cache write loses
		// a race with another reader, withdrawal or generation change.
		_ = s.installJobIndex(ctx, d, rows, old)
	}
	out := make([]JobRecord, len(rows))
	for i := range rows {
		out[i] = rows[i].Record
	}
	slices.SortFunc(out, func(a, b JobRecord) int {
		if c := cmp.Compare(b.UpdatedAt, a.UpdatedAt); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})
	return out, nil
}

var jobDocumentID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *firestoreStore) Detail(ctx context.Context, project Project, ids []string) (map[string][]Command, error) {
	var out map[string][]Command
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		now := time.Now()
		if _, err := s.currentProject(tx, project, now); err != nil {
			return err
		}
		out = make(map[string][]Command, len(ids))
		runs := s.runs(projectID(project.Tenant), project.Generation)
		refs := make([]*firestore.DocumentRef, len(ids))
		for i, id := range ids {
			if !jobDocumentID.MatchString(id) {
				return ErrNotFound
			}
			refs[i] = runs.Doc(id)
		}
		for batch := range slices.Chunk(refs, 100) {
			snaps, err := tx.GetAll(batch)
			if err != nil {
				return err
			}
			for _, snap := range snaps {
				if !snap.Exists() {
					continue
				}
				var row jobDoc
				if err := snap.DataTo(&row); err != nil {
					return err
				}
				if row.ExpireAt.After(now) && row.Record.Listed && row.Record.Commands != nil {
					out[snap.Ref.ID] = row.Record.Commands
				}
			}
		}
		return nil
	}, firestore.ReadOnly)
	if err != nil {
		return nil, err
	}
	return out, nil
}
