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
	"sync/atomic"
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
		Planned(context.Context, []string, func(Repository) bool) (map[int64]int64, error)
		Count(context.Context, Counted) error
		Tallies(context.Context, func(Repository) bool) (map[int64]TallyDay, error)
		Records(context.Context, Repository, string, []RunRecord) ([]RunRecord, error)
		Get(context.Context, Repository, int64, int64) (RunRecord, error)
		Withdraw(context.Context, Repository) error
		RememberLogin(context.Context, string, time.Time) error
		ConsumeLogin(context.Context, string) (bool, error)
	}
)

type firestoreStore struct {
	client     *firestore.Client
	backfilled atomic.Bool // the stored reports are known to be tallied
}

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
	// IssuedAt is the signing time of the job token that claimed a GitLab
	// project's name.
	IssuedAt int64 `firestore:"issued_at,omitempty"`
}
type runDoc struct {
	Record   RunRecord `firestore:"record"`
	SortKey  string    `firestore:"sort_key"`
	ExpireAt time.Time `firestore:"expire_at"`
}

func (d repositoryDoc) repo() Repository {
	return Repository{d.ID, d.OwnerID, d.InstallationID, d.Mode, d.Visibility}
}

func nameHash(name string) string { return hostNameHash("github.com/" + name) }

// hostNameHash keys a host-qualified repository name.
func hostNameHash(name string) string {
	sum := sha256.Sum256([]byte("stoop reports name v1\n" + strings.ToLower(name)))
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
		if err = tx.Set(s.nameRef(hash), nameDoc{ID: repo.ID, ExpireAt: expires}); err != nil {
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

// Projects outside GitHub share the repos and names collections, under IDs no
// GitHub repository can have, so the existing TTL policies cover them. Their
// job rows sit in runs collections for the same reason.
const projectPrefix = "p-"

// errSource refuses a report from somewhere other than the pinned source.
var errSource = errors.New("report source differs from the pinned source")

// Project is one reported project outside GitHub.
type Project struct {
	Tenant string `firestore:"tenant"`
	// Source is host/path. SourceID is the source host's repository ID, so
	// that someone who later takes the name cannot read old reports.
	Source     string `firestore:"source"`
	SourceID   string `firestore:"source_id"`
	Mode       string `firestore:"mode"`
	Visibility string `firestore:"visibility"`
	Generation string `firestore:"generation"`
	// First is when the tenant's first report was stored. A source repository
	// created later did not produce it.
	First time.Time `firestore:"first_reported"`
	// IssuedAt is when the publishing job's token was signed. It orders claims
	// on a path's name.
	IssuedAt int64 `firestore:"-"`
}

// JobRecord is the latest cumulative report of one job or shard. Only the
// original document holds Commands. Its projection keeps the ID and Listed.
type JobRecord struct {
	ID         string      `firestore:"-"`
	Run        string      `firestore:"run"`
	PipelineID string      `firestore:"pipeline_id,omitempty"`
	Job        string      `firestore:"job"`
	Shard      int64       `firestore:"shard"`
	Seq        int64       `firestore:"seq"`
	SHA        string      `firestore:"sha"`
	Ref        string      `firestore:"ref"`
	Totals     JobTotals   `firestore:"totals"`
	StartedAt  int64       `firestore:"started_at,omitempty"`
	RefKind    string      `firestore:"ref_kind,omitempty"`
	PR         *int64      `firestore:"pr,omitempty"`
	Comparison *Comparison `firestore:"comparison,omitempty"`
	Rate       *int64      `firestore:"rate,omitempty"`
	Facts      *runFacts   `firestore:"facts,omitempty"`
	Listed     bool        `firestore:"listed,omitempty"`
	Commands   []Command   `firestore:"commands,omitempty"`
	// Reported marks a SHA the job named rather than its token.
	Reported  bool  `firestore:"reported"`
	UpdatedAt int64 `firestore:"updated_at"`
}

// ProjectStore keeps the reports of projects outside GitHub.
type ProjectStore interface {
	Project(ctx context.Context, tenant string) (Project, error)
	// ProjectByName finds a GitLab project by its host-qualified path.
	ProjectByName(ctx context.Context, name string) (Project, error)
	PublishJob(ctx context.Context, project Project, record JobRecord) error
	// Jobs returns the latest rows and whether older ones were left out.
	Jobs(ctx context.Context, project Project, limit int) ([]JobRecord, bool, error)
	// Rows returns the retained history, newest update first, without commands.
	Rows(ctx context.Context, project Project) ([]JobRecord, error)
	// Detail only returns commands still available in this generation.
	Detail(ctx context.Context, project Project, ids []string) (map[string][]Command, error)
	// PinSourceID records id on first use and reports whether it matches. It
	// records no source created after the tenant's first report.
	PinSourceID(ctx context.Context, tenant, id string, created time.Time) (bool, error)
	WithdrawProject(ctx context.Context, project Project) error
}

// NewProjectStore shares the reports database with NewStore.
func NewProjectStore(client *firestore.Client) ProjectStore { return &firestoreStore{client: client} }

type projectDoc struct {
	Project
	ExpireAt   time.Time `firestore:"expire_at"`
	Index      *jobIndex `firestore:"job_index,omitempty"`
	UpdateTime time.Time `firestore:"-"`
	ReadTime   time.Time `firestore:"-"`
}

type jobDoc struct {
	Record   JobRecord `firestore:"record"`
	SortKey  string    `firestore:"sort_key"`
	ExpireAt time.Time `firestore:"expire_at"`
}

func projectID(tenant string) string {
	sum := sha256.Sum256([]byte(tenant))
	return projectPrefix + hex.EncodeToString(sum[:])
}

// named reports whether readers find this project by its source path.
func (p Project) named() bool { return strings.HasPrefix(p.Tenant, "gitlab:") }

func (d projectDoc) live(now time.Time) bool {
	return d.ExpireAt.After(now) && d.Mode != "withdrawn" && generationPattern.MatchString(d.Generation)
}

func (s *firestoreStore) projectDoc(tx *firestore.Transaction, tenant string) (projectDoc, bool, error) {
	var d projectDoc
	snap, err := tx.Get(s.repoRef(projectID(tenant)))
	if missing(err) {
		return d, false, nil
	}
	if err != nil {
		return d, false, err
	}
	if err := snap.DataTo(&d); err != nil {
		return d, false, err
	}
	if d.Tenant != tenant {
		return d, false, errors.New("invalid report project")
	}
	d.UpdateTime, d.ReadTime = snap.UpdateTime, snap.ReadTime
	return d, true, nil
}

func (s *firestoreStore) Project(ctx context.Context, tenant string) (Project, error) {
	var out Project
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		d, ok, err := s.projectDoc(tx, tenant)
		if err != nil {
			return err
		}
		if !ok || !d.live(time.Now()) {
			return ErrNotFound
		}
		out = d.Project
		return nil
	}, firestore.ReadOnly)
	return out, err
}

func (s *firestoreStore) ProjectByName(ctx context.Context, name string) (Project, error) {
	var out Project
	hash := hostNameHash(name)
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		ns, err := tx.Get(s.nameRef(hash))
		if missing(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var n nameDoc
		if err := ns.DataTo(&n); err != nil {
			return err
		}
		if !strings.HasPrefix(n.ID, projectPrefix) || !n.ExpireAt.After(time.Now()) {
			return ErrNotFound
		}
		snap, err := tx.Get(s.repoRef(n.ID))
		if missing(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var d projectDoc
		if err := snap.DataTo(&d); err != nil {
			return err
		}
		if !d.live(time.Now()) || projectID(d.Tenant) != n.ID || hostNameHash(d.Source) != hash {
			return ErrNotFound
		}
		out = d.Project
		return nil
	}, firestore.ReadOnly)
	return out, err
}

func (s *firestoreStore) PublishJob(ctx context.Context, project Project, record JobRecord) error {
	gen, err := newGeneration()
	if err != nil {
		return err
	}
	id := projectID(project.Tenant)
	sum := sha256.Sum256([]byte(record.Run + "\x00" + record.Job + "\x00" + strconv.FormatInt(record.Shard, 10)))
	jobID := hex.EncodeToString(sum[:])
	record.Listed = record.Commands != nil
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		old, exists, err := s.projectDoc(tx, project.Tenant)
		if err != nil {
			return err
		}
		// GitLab signs the path of the project its ID names, so a rename
		// follows. Any other change of source needs an operator.
		if exists && old.Source != project.Source && !project.named() {
			return errSource
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		expires := now.Add(retention)
		next := projectDoc{Project: project, ExpireAt: expires}
		next.Generation, next.First = gen, now
		if exists && old.Source == project.Source && !old.First.IsZero() {
			next.First = old.First
		}
		if exists && old.Source == project.Source && next.SourceID == "" {
			next.SourceID = old.SourceID
		}
		// A change of source, mode or visibility makes earlier rows unreachable.
		keep := exists && old.live(now) && old.Source == next.Source && old.SourceID == next.SourceID &&
			old.Mode == next.Mode && old.Visibility == next.Visibility
		if keep {
			next.Generation, next.Index = old.Generation, old.Index
		}
		jobRef := s.runs(id, next.Generation).Doc(jobID)
		snap, err := tx.Get(jobRef)
		if err == nil {
			var row jobDoc
			if err := snap.DataTo(&row); err != nil {
				return err
			}
			// Totals are cumulative, so an old or repeated one adds nothing.
			if keep && row.ExpireAt.After(now) && row.Record.Seq >= record.Seq {
				return nil
			}
		} else if !missing(err) {
			return err
		}
		// Every job of a matrix publishes, so rewrite the shared documents
		// only when they change or once a day to extend their retention.
		if !keep || old.ExpireAt.Before(expires.Add(-24*time.Hour)) {
			// A token signed before another tenant claimed the name cannot
			// take it back.
			claim := project.named()
			if claim {
				holder, held, err := s.name(tx, hostNameHash(project.Source))
				if err != nil {
					return err
				}
				claim = !held || holder.ID == id || !holder.ExpireAt.After(now) || holder.IssuedAt < project.IssuedAt
			}
			if err := tx.Set(s.repoRef(id), next); err != nil {
				return err
			}
			if claim {
				if err := tx.Set(s.nameRef(hostNameHash(project.Source)), nameDoc{ID: id, ExpireAt: expires, IssuedAt: project.IssuedAt}); err != nil {
					return err
				}
			}
		}
		key := fmt.Sprintf("%016d-%s", record.UpdatedAt, jobID)
		return tx.Set(jobRef, jobDoc{record, key, expires})
	})
}

func (s *firestoreStore) Jobs(ctx context.Context, project Project, limit int) ([]JobRecord, bool, error) {
	var out []JobRecord
	more := false
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		out, more = nil, false
		now := time.Now()
		if _, err := s.currentProject(tx, project, now); err != nil {
			return err
		}
		it := tx.Documents(s.jobSummaries(project).OrderBy("sort_key", firestore.Desc).Limit(limit + 1))
		defer it.Stop()
		for {
			snap, err := it.Next()
			if err == iterator.Done {
				return nil
			}
			if err != nil {
				return err
			}
			var row jobDoc
			if err := snap.DataTo(&row); err != nil {
				return err
			}
			if row.ExpireAt.After(now) {
				if len(out) == limit {
					more = true
					return nil
				}
				row.Record.ID = snap.Ref.ID
				out = append(out, row.Record)
			}
		}
	}, firestore.ReadOnly)
	return out, more, err
}

// name reads the holder of a name.
func (s *firestoreStore) name(tx *firestore.Transaction, hash string) (nameDoc, bool, error) {
	var n nameDoc
	snap, err := tx.Get(s.nameRef(hash))
	if missing(err) {
		return n, false, nil
	}
	if err != nil {
		return n, false, err
	}
	err = snap.DataTo(&n)
	return n, err == nil, err
}

func (s *firestoreStore) PinSourceID(ctx context.Context, tenant, id string, created time.Time) (bool, error) {
	matched := false
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		matched = false
		d, ok, err := s.projectDoc(tx, tenant)
		if err != nil || !ok {
			return err
		}
		if d.SourceID != "" {
			matched = d.SourceID == id
			return nil
		}
		if created.IsZero() || d.First.IsZero() || created.After(d.First) {
			return nil
		}
		matched = true
		d.SourceID = id
		return tx.Set(s.repoRef(projectID(tenant)), d)
	})
	return matched && err == nil, err
}

func (s *firestoreStore) WithdrawProject(ctx context.Context, project Project) error {
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		d, ok, err := s.projectDoc(tx, project.Tenant)
		if err != nil || !ok || d.Generation != project.Generation {
			return err
		}
		// Another tenant may hold the name by now.
		own := false
		if project.named() {
			holder, held, err := s.name(tx, hostNameHash(d.Source))
			if err != nil {
				return err
			}
			own = held && holder.ID == projectID(project.Tenant)
		}
		d.Mode, d.Generation, d.Index = "withdrawn", "", nil
		if err := tx.Set(s.repoRef(projectID(project.Tenant)), d); err != nil {
			return err
		}
		if !own {
			return nil
		}
		return tx.Delete(s.nameRef(hostNameHash(d.Source)))
	})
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
