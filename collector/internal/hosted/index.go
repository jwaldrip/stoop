package hosted

import (
	"bytes"
	"cmp"
	"context"
	"encoding/gob"
	"fmt"
	"reflect"
	"slices"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
)

// A publisher that predates the index replaces the repo document without this
// marker. Never treat its next upload as the first row of an empty index.
// Bump the version when changing the projection or its encoding.
const attemptIndexVersion = 1

type attemptIndex struct {
	Version int64  `firestore:"version"`
	ID      string `firestore:"id"`
	Blocks  int64  `firestore:"blocks"`
}

func newAttemptIndex(id string) *attemptIndex {
	return &attemptIndex{Version: attemptIndexVersion, ID: id}
}

func (i *attemptIndex) current() bool {
	return i != nil && i.Version == attemptIndexVersion && i.Blocks > 0 && generationPattern.MatchString(i.ID)
}

// Reuse the runs collection group's TTL and record index exemption. The index
// has a separate path so neither List nor an older collector can see its rows.
func (s *firestoreStore) indexRuns(d repositoryDoc) *firestore.CollectionRef {
	return s.indexBlocks(d.ID, d.Generation, d.Index.ID)
}

func (s *firestoreStore) indexBlocks(id, generation, index string) *firestore.CollectionRef {
	return s.repoRef(id).Collection("indexes").Doc(generation + "_" + index).Collection("runs")
}

type indexRow interface {
	blockKey() string
	deadline() int64
}

type indexedAttempt struct {
	Record  RunRecord
	Expires int64 // Firestore timestamps have microsecond precision.
}

func (r indexedAttempt) blockKey() string { return attemptKey(r.Record.Run) }
func (r indexedAttempt) deadline() int64  { return r.Expires }

type attemptBlock struct {
	SortKey  string    `firestore:"sort_key"`
	Record   []byte    `firestore:"record"`
	ExpireAt time.Time `firestore:"expire_at"`
}

func withoutCommands(r RunRecord) RunRecord {
	r.Commands = nil
	return r
}

// Each document ID is the inclusive lower bound of its (run, attempt)
// interval, not a timestamp: even a replacement with a new start time lands
// in the same block. Splits only introduce new bounds inside that interval.
func attemptKey(r Run) string { return fmt.Sprintf("%016d_%05d", r.ID, r.Attempt) }

func compareAttempt(a, b indexedAttempt) int {
	if c := cmp.Compare(a.Record.Run.ID, b.Record.Run.ID); c != 0 {
		return c
	}
	return cmp.Compare(a.Record.Run.Attempt, b.Record.Run.Attempt)
}

func decodeBlock[T indexRow](snap *firestore.DocumentSnapshot) ([]T, error) {
	var block attemptBlock
	if err := snap.DataTo(&block); err != nil {
		return nil, err
	}
	var entries []T
	err := gob.NewDecoder(bytes.NewReader(block.Record)).Decode(&entries)
	return entries, err
}

// Split sorted ranges rather than imposing a history limit. Keep each write
// well under Firestore's 1 MiB document limit, even for class-heavy records.
const blockRows = 512

func writeBlocks[T indexRow](lower string, rows []T, write func(string, attemptBlock) error) error {
	if len(rows) == 0 {
		return nil
	}
	if len(rows) <= blockRows {
		var data bytes.Buffer
		if err := gob.NewEncoder(&data).Encode(rows); err != nil {
			return err
		}
		if data.Len() <= 768*1024 {
			// Never extend a row's retention to that of its neighbors.
			// After TTL removes a block, rebuild its live rows from the
			// authoritative documents.
			earliest := rows[0].deadline()
			for i := 1; i < len(rows); i++ {
				earliest = min(earliest, rows[i].deadline())
			}
			return write(lower, attemptBlock{SortKey: lower, Record: data.Bytes(), ExpireAt: time.UnixMicro(earliest).UTC()})
		}
		if len(rows) == 1 {
			return fmt.Errorf("hosted attempt exceeds index document limit")
		}
	}
	mid := len(rows) / 2
	if err := writeBlocks(lower, rows[:mid], write); err != nil {
		return err
	}
	return writeBlocks(rows[mid].blockKey(), rows[mid:], write)
}

func (s *firestoreStore) indexPublish(tx *firestore.Transaction, d *repositoryDoc, r RunRecord, now time.Time) error {
	if d.Index == nil {
		return nil
	}
	blocks := s.indexRuns(*d)
	lower := "0"
	var rows []indexedAttempt
	if d.Index.Blocks > 0 {
		// Firestore supports descending scans of an indexed field, not
		// a descending scan of the document key alone.
		it := tx.Documents(blocks.OrderBy("sort_key", firestore.Desc).StartAt(attemptKey(r.Run)).Limit(1))
		snap, err := it.Next()
		it.Stop()
		if err == nil {
			lower = snap.Ref.ID
			rows, err = decodeBlock[indexedAttempt](snap)
			if err != nil {
				// A damaged projection must not block the authoritative upload.
				d.Index = nil
				return nil
			}
			d.Index.Blocks--
		} else if err != iterator.Done {
			return err
		}
	}
	rows = slices.DeleteFunc(rows, func(row indexedAttempt) bool {
		return row.Expires <= now.UnixMicro() || (row.Record.Run.ID == r.Run.ID && row.Record.Run.Attempt == r.Run.Attempt)
	})
	rows = append(rows, indexedAttempt{withoutCommands(r), d.ExpireAt.UnixMicro()})
	slices.SortFunc(rows, compareAttempt)
	return writeBlocks(lower, rows, func(key string, block attemptBlock) error {
		d.Index.Blocks++
		return tx.Set(blocks.Doc(key), block)
	})
}

func (s *firestoreStore) readIndex(tx *firestore.Transaction, d repositoryDoc, now int64) ([]RunRecord, bool, error) {
	if !d.Index.current() {
		return nil, false, nil
	}
	it := tx.Documents(s.indexRuns(d))
	defer it.Stop()
	var records []RunRecord
	var count int64
	for {
		snap, err := it.Next()
		if err == iterator.Done {
			// A missing block (including asynchronous TTL deletion) invalidates
			// the marker. Never serve a plausible-looking partial history.
			return records, count == d.Index.Blocks, nil
		}
		if err != nil {
			return nil, false, err
		}
		rows, err := decodeBlock[indexedAttempt](snap)
		if err != nil {
			return nil, false, nil
		}
		count++
		for _, row := range rows {
			if row.Expires > now {
				records = append(records, row.Record)
			}
		}
	}
}

// Only a legacy or invalid index takes this path. Project the individual
// fields on the server: selecting record itself would transfer every command.
func (s *firestoreStore) projectAttempts(tx *firestore.Transaction, d repositoryDoc, now time.Time) ([]indexedAttempt, error) {
	q := s.runs(d.ID, d.Generation).Select("expire_at", "record.v", "record.mode", "record.run",
		"record.totals", "record.savings", "record.truncated", "record.cost", "record.comparison",
		"record.badge_snapshot", "record.breakdown")
	it := tx.Documents(q)
	defer it.Stop()
	var rows []indexedAttempt
	for {
		snap, err := it.Next()
		if err == iterator.Done {
			return rows, nil
		}
		if err != nil {
			return nil, err
		}
		var row runDoc
		if err := snap.DataTo(&row); err != nil {
			return nil, err
		}
		if row.ExpireAt.After(now) {
			rows = append(rows, indexedAttempt{row.Record, row.ExpireAt.UnixMicro()})
		}
	}
}

// Build in a fresh namespace so an interrupted rebuild is invisible and its
// blocks expire on their own. Batches stay under the 10 MiB commit limit.
// Every publish/withdraw rewrites the repository: the final precondition
// prevents a slow builder from replacing a newer snapshot or generation.
func (s *firestoreStore) installIndex(ctx context.Context, d repositoryDoc, rows []indexedAttempt) error {
	id, err := newGeneration()
	if err != nil {
		return err
	}
	d.Index = newAttemptIndex(id)
	blocks := s.indexRuns(d)
	slices.SortFunc(rows, compareAttempt)
	return installBlocks(ctx, s.client, blocks, rows, func(batch *firestore.WriteBatch, count int64) {
		d.Index.Blocks = count
		batch.Update(s.repoRef(d.ID), []firestore.Update{{Path: "attempt_index", Value: d.Index}}, firestore.LastUpdateTime(d.UpdateTime))
	})
}

// Publish the marker in the final batch. Readers never observe staged blocks.
func installBlocks[T indexRow](ctx context.Context, db *firestore.Client, blocks *firestore.CollectionRef, rows []T, publish func(*firestore.WriteBatch, int64)) error {
	batch := db.Batch()
	var count int64
	err := writeBlocks("0", rows, func(key string, block attemptBlock) error {
		if count > 0 && count%8 == 0 {
			if _, err := batch.Commit(ctx); err != nil {
				return err
			}
			batch = db.Batch()
		}
		batch.Set(blocks.Doc(key), block)
		count++
		return nil
	})
	if err != nil {
		return err
	}
	publish(batch, count)
	_, err = batch.Commit(ctx)
	return err
}

// Attempts reads one consistent generation, without command payloads.
func (s *firestoreStore) Attempts(ctx context.Context, repo Repository) (string, []RunRecord, error) {
	var d repositoryDoc
	var records []RunRecord
	var projected []indexedAttempt
	var ready bool
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		now := time.Now()
		var err error
		d, err = s.current(tx, repo, now)
		if err != nil {
			return err
		}
		records, ready, err = s.readIndex(tx, d, now.UnixMicro())
		if err != nil || ready {
			return err
		}
		projected, err = s.projectAttempts(tx, d, now)
		return err
	}, firestore.ReadOnly)
	if err != nil {
		return "", nil, err
	}
	if !ready {
		// The projected snapshot remains authoritative even if another writer
		// won the race or the cache write failed. Retry on the next miss.
		_ = s.installIndex(ctx, d, projected)
		records = make([]RunRecord, len(projected))
		for i := range projected {
			records[i] = projected[i].Record
		}
	}
	return d.Generation, records, nil
}

// Records reauthorizes the generation even for an empty selection. GetAll
// preserves request order and only hydrates the selected attempts.
func (s *firestoreStore) Records(ctx context.Context, repo Repository, generation string, selected []RunRecord) ([]RunRecord, error) {
	out := make([]RunRecord, len(selected))
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		now := time.Now()
		d, err := s.current(tx, repo, now)
		if err != nil {
			return err
		}
		if d.Generation != generation {
			return ErrNotFound
		}
		if len(selected) == 0 {
			return nil
		}
		runs := s.runs(repo.ID, generation)
		refs := make([]*firestore.DocumentRef, len(selected))
		for i, r := range selected {
			refs[i] = runs.Doc(runID(r.Run.ID, r.Run.Attempt))
		}
		snaps, err := tx.GetAll(refs)
		if err != nil {
			return err
		}
		for i, snap := range snaps {
			if !snap.Exists() {
				return ErrHistoryChanged
			}
			var row runDoc
			if err := snap.DataTo(&row); err != nil {
				return err
			}
			if !row.ExpireAt.After(now) || !reflect.DeepEqual(withoutCommands(row.Record), selected[i]) {
				return ErrHistoryChanged
			}
			out[i] = row.Record
		}
		return nil
	}, firestore.ReadOnly)
	if err != nil {
		return nil, err
	}
	return out, nil
}
