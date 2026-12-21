package store

import (
	"context"
	"errors"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
)

type Source string

const (
	CI        Source = schema.GitHubActions
	Developer Source = schema.Developer
)

const JobTTLDays = 35

var (
	ErrUnavailable    = errors.New("store unavailable")
	ErrIndexMissing   = errors.New("store index missing")
	ErrBadDoc         = errors.New("invalid stored document")
	ErrExists         = errors.New("day already exists")
	ErrOutOfOrder     = errors.New("fold out of order")
	ErrReadAfterWrite = errors.New("transaction read after write")
)

type Job struct {
	ID          string          `firestore:"-"`
	PKey        string          `firestore:"pkey"`
	Source      Source          `firestore:"source"`
	Day         string          `firestore:"day"`
	Established bool            `firestore:"established"`
	Seq         int64           `firestore:"seq"`
	AcceptedAt  time.Time       `firestore:"accepted_at"`
	Counters    schema.Counters `firestore:"-"`
	Timed       *Timed          `firestore:"-"`
	ExpireAt    time.Time       `firestore:"expire_at"`
}

type Project struct {
	ID         string    `firestore:"-"`
	LastDay    string    `firestore:"last_day"`
	PrevDay    string    `firestore:"prev_day"`
	DevLastDay string    `firestore:"dev_last_day"`
	DevPrevDay string    `firestore:"dev_prev_day"`
	ExpireAt   time.Time `firestore:"expire_at"`
}

type Filter struct {
	PKey   string // Empty selects all accepted jobs of Source.
	Source Source
	Days   []string
}
type Work struct {
	Jobs, BaselineMS, WorkMS int64
}

type Timed struct {
	Jobs, Checks, SavedMS, OverheadMS, BaselineMS int64
	Work                                          Work
}

type Agg struct {
	Jobs         int64
	JobsSkipping int64
	Counters     schema.Counters
	Timed        Timed
}

// Sums is what a badge needs of a project's jobs: how many a Filter selects
// and the milliseconds they saved and spent. Each field equals the matching
// field of Aggregate for the same Filter.
type (
	Sums struct{ Jobs, SavedMS, OverheadMS int64 }
	Day  struct {
		Date string
		CI   Agg
		Dev  schema.Counters
	}
)

type Checkpoint struct {
	Through           string
	Folded            int64
	Unverified        int64
	UnverifiedThrough string
	CI                Agg
	Dev               schema.Counters
}

type Tx interface {
	Job(id string) (Job, bool, error)
	Project(pkey string) (Project, bool, error)
	Launch() (string, string, error)
	Checkpoint() (Checkpoint, bool, error)
	Day(date string) (Day, bool, error)
	HasDay(from, to string) (bool, error)
	PutJob(Job) error
	PutProject(Project) error
	PutLaunch(ci, developer string) error
	PutDay(Day) error
	PutCheckpoint(Checkpoint) error
}

type Store interface {
	Update(context.Context, func(Tx) error) error
	Count(context.Context, Filter) (int64, error)
	Aggregate(context.Context, Filter) (Agg, error)
	// Sums reads only what a badge shows. It refuses a Filter with an empty
	// PKey with ErrBadDoc: an empty PKey selects every project's jobs.
	Sums(context.Context, Filter) (Sums, error)
	HasProject(context.Context, string) (bool, error)
	ProjectsSince(context.Context, string) (int64, error)
	Checkpoint(context.Context) (Checkpoint, bool, error)
	Days(context.Context, string, string) ([]Day, error)
	FirstDay(context.Context, Source, string, string) (string, bool, error)
	Launch(context.Context) (string, string, error)
	MarkLaunch(context.Context, Source, string) error
	DeleteProject(context.Context, string, int) (int64, bool, error)
}
