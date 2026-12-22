package hosted

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	ErrNotFound       = errors.New("hosted record not found")
	ErrInvalidCursor  = errors.New("invalid history cursor")
	ErrHistoryChanged = errors.New("hosted run changed since selection")
)

type (
	Repository struct{ ID, OwnerID, InstallationID, Mode, Visibility string }
	Store      interface {
		Lookup(context.Context, string) (Repository, error)
		Publish(context.Context, string, Repository, RunRecord) error
		List(context.Context, Repository, string, int) ([]RunRecord, string, error)
		Attempts(context.Context, Repository) (string, []RunRecord, error)
		Planned(context.Context, func(Repository) bool) (map[int64]int64, error)
		Records(context.Context, Repository, string, []RunRecord) ([]RunRecord, error)
		Get(context.Context, Repository, int64, int64) (RunRecord, error)
		Withdraw(context.Context, Repository) error
		RememberLogin(context.Context, string, time.Time) error
		ConsumeLogin(context.Context, string) (bool, error)
	}
)

type firestoreStore struct{ client *firestore.Client }

func NewStore(client *firestore.Client) Store { return &firestoreStore{client: client} }

const retention = 90 * 24 * time.Hour

var (
	numericID         = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
	generationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	sortPattern       = regexp.MustCompile(`^[0-9]{16}-[0-9]{5}-[0-9]{16}$`)
)

type repositoryDoc struct {
	ID             string        `firestore:"id"`
	OwnerID        string        `firestore:"owner_id"`
	InstallationID string        `firestore:"installation_id"`
	Mode           string        `firestore:"mode"`
	Visibility     string        `firestore:"visibility"`
	NameHash       string        `firestore:"name_hash"`
	Generation     string        `firestore:"generation"`
	ExpireAt       time.Time     `firestore:"expire_at"`
	Index          *attemptIndex `firestore:"attempt_index,omitempty"`
	UpdateTime     time.Time     `firestore:"-"`
}
type nameDoc struct {
	ID       string    `firestore:"repo_id"`
	ExpireAt time.Time `firestore:"expire_at"`
}
type runDoc struct {
	Record   RunRecord `firestore:"record"`
	SortKey  string    `firestore:"sort_key"`
	ExpireAt time.Time `firestore:"expire_at"`
}

func (d repositoryDoc) repo() Repository {
	return Repository{d.ID, d.OwnerID, d.InstallationID, d.Mode, d.Visibility}
}

func nameHash(name string) string {
	sum := sha256.Sum256([]byte("stoop reports name v1\ngithub.com/" + strings.ToLower(name)))
	return hex.EncodeToString(sum[:])
}

func validRepo(r Repository) bool {
	return numericID.MatchString(r.ID) && numericID.MatchString(r.OwnerID) && numericID.MatchString(r.InstallationID) && (r.Mode == "public" || r.Mode == "private") && (r.Visibility == "public" || r.Visibility == "private" || r.Visibility == "internal") && (r.Mode != "public" || r.Visibility == "public")
}

// Login states use only a digest as their document key. Expiry is checked on
// consumption; Firestore TTL is the cleanup backstop.
func (s *firestoreStore) loginRef(nonce string) *firestore.DocumentRef {
	sum := sha256.Sum256([]byte("stoop reports login state v1\n" + nonce))
	return s.client.Collection("login_states").Doc(hex.EncodeToString(sum[:]))
}

func (s *firestoreStore) RememberLogin(ctx context.Context, nonce string, expiry time.Time) error {
	if len(nonce) != 43 || !expiry.After(time.Now()) || expiry.After(time.Now().Add(10*time.Minute)) {
		return errors.New("invalid login state")
	}
	_, err := s.loginRef(nonce).Create(ctx, map[string]any{"expire_at": expiry})
	return err
}

func (s *firestoreStore) ConsumeLogin(ctx context.Context, nonce string) (bool, error) {
	if len(nonce) != 43 {
		return false, nil
	}
	ref := s.loginRef(nonce)
	consumed := false
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		consumed = false
		snap, err := tx.Get(ref)
		if missing(err) {
			return nil
		}
		if err != nil {
			return err
		}
		var state struct {
			ExpireAt time.Time `firestore:"expire_at"`
		}
		if err := snap.DataTo(&state); err != nil {
			return err
		}
		consumed = state.ExpireAt.After(time.Now())
		return tx.Delete(ref)
	})
	return consumed, err
}

func (s *firestoreStore) repoRef(id string) *firestore.DocumentRef {
	return s.client.Collection("repos").Doc(id)
}

func (s *firestoreStore) nameRef(hash string) *firestore.DocumentRef {
	return s.client.Collection("names").Doc(hash)
}

func (s *firestoreStore) runs(id, gen string) *firestore.CollectionRef {
	return s.repoRef(id).Collection("generations").Doc(gen).Collection("runs")
}

func runID(id, attempt int64) string {
	return strconv.FormatInt(id, 10) + "_" + strconv.FormatInt(attempt, 10)
}

func newGeneration() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func missing(err error) bool { return status.Code(err) == codes.NotFound }

// current verifies that both the name mapping and the generation still belong
// to the exact identity/mode provided by the authorization layer.
func (s *firestoreStore) current(tx *firestore.Transaction, repo Repository, now time.Time) (repositoryDoc, error) {
	var doc repositoryDoc
	if !validRepo(repo) {
		return doc, ErrNotFound
	}
	snap, err := tx.Get(s.repoRef(repo.ID))
	if missing(err) {
		return doc, ErrNotFound
	}
	if err != nil {
		return doc, err
	}
	if err = snap.DataTo(&doc); err != nil {
		return doc, err
	}
	if doc.repo() != repo || !doc.ExpireAt.After(now) || !generationPattern.MatchString(doc.Generation) || len(doc.NameHash) != 64 {
		return doc, ErrNotFound
	}
	ns, err := tx.Get(s.nameRef(doc.NameHash))
	if missing(err) {
		return doc, ErrNotFound
	}
	if err != nil {
		return doc, err
	}
	var n nameDoc
	if err = ns.DataTo(&n); err != nil {
		return doc, err
	}
	if n.ID != repo.ID || !n.ExpireAt.After(now) {
		return doc, ErrNotFound
	}
	doc.UpdateTime = snap.UpdateTime
	return doc, nil
}

func (s *firestoreStore) Lookup(ctx context.Context, fullName string) (Repository, error) {
	var out Repository
	hash := nameHash(fullName)
	now := time.Now()
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		ns, err := tx.Get(s.nameRef(hash))
		if missing(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var n nameDoc
		if err = ns.DataTo(&n); err != nil {
			return err
		}
		if !numericID.MatchString(n.ID) || !n.ExpireAt.After(now) {
			return ErrNotFound
		}
		snap, err := tx.Get(s.repoRef(n.ID))
		if missing(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var d repositoryDoc
		if err = snap.DataTo(&d); err != nil {
			return err
		}
		if d.NameHash != hash || d.ID != n.ID || !d.ExpireAt.After(now) || !validRepo(d.repo()) || !generationPattern.MatchString(d.Generation) {
			return ErrNotFound
		}
		out = d.repo()
		return nil
	})
	return out, err
}

func (s *firestoreStore) Publish(ctx context.Context, fullName string, repo Repository, rec RunRecord) error {
	if !validRepo(repo) || rec.Mode != repo.Mode {
		return errors.New("invalid repository")
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err = DecodeRun(raw); err != nil {
		return err
	}
	gen, err := newGeneration()
	if err != nil {
		return err
	}
	hash := nameHash(fullName)
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		ref := s.repoRef(repo.ID)
		snap, err := tx.Get(ref)
		var old repositoryDoc
		if err == nil {
			if err = snap.DataTo(&old); err != nil {
				return err
			}
		} else if !missing(err) {
			return err
		}
		nameSnap, nameErr := tx.Get(s.nameRef(hash))
		var existing nameDoc
		if nameErr == nil {
			if err = nameSnap.DataTo(&existing); err != nil {
				return err
			}
		} else if !missing(nameErr) {
			return nameErr
		}
		// A new generation makes all previous records unreachable after identity,
		// visibility, mode, name or retention changes, including withdrawal.
		now := time.Now().UTC().Truncate(time.Microsecond)
		expires := now.Add(retention)
		d := repositoryDoc{
			ID: repo.ID, OwnerID: repo.OwnerID, InstallationID: repo.InstallationID,
			Mode: repo.Mode, Visibility: repo.Visibility, NameHash: hash,
			Generation: gen, ExpireAt: expires, Index: newAttemptIndex(gen),
		}
		if old.repo() == repo && old.NameHash == hash && old.ExpireAt.After(now) && generationPattern.MatchString(old.Generation) && nameErr == nil && existing.ID == repo.ID && existing.ExpireAt.After(now) {
			d.Generation = old.Generation
			d.Index = old.Index
			if !d.Index.current() {
				d.Index = nil
			}
		}
		if err := s.indexPublish(tx, &d, rec, now); err != nil {
			return err
		}
		key := fmt.Sprintf("%016d-%05d-%016d", rec.Run.StartedAt, rec.Run.Attempt, rec.Run.ID)
		if err = tx.Set(ref, d); err != nil {
			return err
		}
		if err = tx.Set(s.nameRef(hash), nameDoc{repo.ID, expires}); err != nil {
			return err
		}
		return tx.Set(s.runs(repo.ID, d.Generation).Doc(runID(rec.Run.ID, rec.Run.Attempt)), runDoc{rec, key, expires})
	})
}

type pageCursor struct {
	Generation string `json:"g"`
	Key        string `json:"k"`
}

func encodeCursor(c pageCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(value string) (pageCursor, error) {
	var c pageCursor
	if len(value) > 256 {
		return c, ErrInvalidCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return c, ErrInvalidCursor
	}
	if json.Unmarshal(b, &c) != nil || !generationPattern.MatchString(c.Generation) || !sortPattern.MatchString(c.Key) {
		return c, ErrInvalidCursor
	}
	return c, nil
}

func (s *firestoreStore) List(ctx context.Context, repo Repository, before string, limit int) ([]RunRecord, string, error) {
	if limit < 1 || limit > 100 {
		return nil, "", errors.New("invalid page size")
	}
	var cursor pageCursor
	var err error
	if before != "" {
		cursor, err = decodeCursor(before)
		if err != nil {
			return nil, "", err
		}
	}
	var records []RunRecord
	var next string
	now := time.Now()
	err = s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		records = nil
		next = ""
		d, err := s.current(tx, repo, now)
		if err != nil {
			return err
		}
		if before != "" && cursor.Generation != d.Generation {
			return ErrInvalidCursor
		}
		q := s.runs(repo.ID, d.Generation).OrderBy("sort_key", firestore.Desc)
		if before != "" {
			q = q.StartAfter(cursor.Key)
		}
		it := tx.Documents(q)
		defer it.Stop()
		last := ""
		for {
			snap, err := it.Next()
			if err == iterator.Done {
				return nil
			}
			if err != nil {
				return err
			}
			var r runDoc
			if err = snap.DataTo(&r); err != nil {
				return err
			}
			if !r.ExpireAt.After(now) {
				continue
			}
			if !sortPattern.MatchString(r.SortKey) {
				return errors.New("invalid stored sort key")
			}
			if len(records) == limit {
				next = encodeCursor(pageCursor{d.Generation, last})
				return nil
			}
			records = append(records, r.Record)
			last = r.SortKey
		}
	})
	return records, next, err
}

func (s *firestoreStore) Get(ctx context.Context, repo Repository, id, attempt int64) (RunRecord, error) {
	var rec RunRecord
	if id < 1 || id > maxSafeInteger || attempt < 1 || attempt > 10000 {
		return rec, ErrNotFound
	}
	now := time.Now()
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		d, err := s.current(tx, repo, now)
		if err != nil {
			return err
		}
		snap, err := tx.Get(s.runs(repo.ID, d.Generation).Doc(runID(id, attempt)))
		if missing(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var r runDoc
		if err = snap.DataTo(&r); err != nil {
			return err
		}
		if !r.ExpireAt.After(now) {
			return ErrNotFound
		}
		rec = r.Record
		return nil
	})
	return rec, err
}

func (s *firestoreStore) Withdraw(ctx context.Context, repo Repository) error {
	now := time.Now()
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		d, err := s.current(tx, repo, now)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		d.Mode = "withdrawn"
		d.Generation = ""
		d.Index = nil
		d.ExpireAt = now.Add(retention)
		if err = tx.Set(s.repoRef(repo.ID), d); err != nil {
			return err
		}
		return tx.Delete(s.nameRef(d.NameHash))
	})
}
