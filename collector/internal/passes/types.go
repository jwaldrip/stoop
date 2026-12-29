// Package passes implements the repository-scoped shared pass service.
package passes

import (
	"context"
	"errors"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

const (
	MaxBlobSize = int64(64 << 20)
	MaxBodySize = int64(1 << 20)
	Retention   = 7 * 24 * time.Hour
)

var (
	ErrNotFound       = errors.New("not found")
	ErrInvalid        = errors.New("invalid request")
	ErrConflict       = errors.New("conflict")
	ErrQuota          = errors.New("quota exhausted")
	ErrCandidateLimit = errors.New("pass candidate limit exceeded")
)

type Pathset struct {
	ID       string `json:"id" firestore:"id"`
	BlobHash string `json:"blob_hash" firestore:"blob_hash"`
}
type PathsetPage struct {
	Pathsets   []Pathset `json:"pathsets"`
	NextCursor *string   `json:"next_cursor,omitempty"`
}
type Probe struct {
	Pathset string `json:"pathset"`
	Content string `json:"content"`
}
type Origin struct {
	RepositoryID   string          `json:"-" firestore:"repository_id"`
	Repository     string          `json:"-" firestore:"repository,omitempty"`
	RunID          string          `json:"run_id" firestore:"run_id"`
	RunAttempt     int64           `json:"run_attempt" firestore:"run_attempt"`
	JobWorkflowRef string          `json:"-" firestore:"job_workflow_ref"`
	WorkflowSHA    string          `json:"-" firestore:"workflow_sha"`
	Event          string          `json:"-" firestore:"event"`
	Ref            string          `json:"-" firestore:"ref"`
	SHA            string          `json:"-" firestore:"sha"`
	Actor          string          `json:"-" firestore:"actor"`
	Provider       ciauth.Provider `json:"-" firestore:"provider"`
	Issuer         string          `json:"-" firestore:"issuer"`
	JobID          string          `json:"-" firestore:"job_id"`
	ConfigRef      string          `json:"-" firestore:"config_ref"`
}
type Envelope struct {
	Key           string  `json:"key"`
	Signature     string  `json:"signature"`
	Pathset       Pathset `json:"pathset"`
	Content       string  `json:"content"`
	ProofHash     string  `json:"proof_hash"`
	Created       uint64  `json:"created"`
	DurationMS    *uint64 `json:"duration_ms"`
	RepairLogless bool    `json:"repair_logless,omitempty"`
	Environment   string  `json:"environment,omitempty"`
	logConfirmed  bool
	sealed        bool
	idle          time.Duration
	protected     time.Time
	manifest      string
	blobs         []byte
}
type Usage struct {
	Key         string `json:"key"`
	Signature   string `json:"signature"`
	ProofHash   string `json:"proof_hash"`
	Replay      bool   `json:"replay,omitempty"`
	Environment string `json:"environment,omitempty"`
	witness     *Origin
	idle        time.Duration
	now         func() time.Time
	reuse       *Origin
}
type Pass struct {
	Signature   string  `json:"signature" firestore:"signature"`
	ProofHash   string  `json:"proof_hash" firestore:"proof_hash"`
	Origin      Origin  `json:"origin" firestore:"origin"`
	ContestedBy *Origin `json:"contested_by" firestore:"contested_by"`
}

type Producer struct {
	Origin    Origin `json:"origin" firestore:"origin"`
	ProofHash string `json:"proof_hash" firestore:"proof_hash"`
	Manifest  string `json:"-" firestore:"manifest,omitempty"`
}

type Reuse struct {
	Origin    Origin `firestore:"origin"`
	ProofHash string `firestore:"proof_hash"`
}

type EnvironmentWitness struct {
	ID     string `firestore:"id"`
	Origin Origin `firestore:"origin"`
}

type WitnessResponse struct {
	RunID      string `json:"run_id"`
	RunAttempt int64  `json:"run_attempt"`
	SHA        string `json:"sha"`
	JobID      string `json:"job_id"`
}

type Candidate struct {
	Pass
	Pathset   Pathset          `json:"pathset"`
	Content   string           `json:"content"`
	Producers []Producer       `json:"producers,omitempty"`
	Reuses    []Reuse          `json:"-"`
	Witness   *WitnessResponse `json:"witness,omitempty"`
}

type CandidatePage struct {
	Candidates []Candidate `json:"candidates"`
	NextCursor *string     `json:"next_cursor"`
}

type Verifier interface {
	Verify(context.Context, string) (ciauth.Identity, error)
}
type UploadReservation struct {
	Size        int64     `firestore:"size"`
	UploadID    string    `firestore:"upload_id"`
	SignedUntil time.Time `firestore:"signed_until"`
	ExpireAt    time.Time `firestore:"expire_at"`
}
type Index interface {
	Allow(context.Context, string, time.Time) (bool, error)
	AllowUse(context.Context, string, time.Time) (bool, error)
	Pathsets(context.Context, string, string, string, time.Time) (PathsetPage, error)
	Candidates(context.Context, string, string, string, time.Time) (CandidatePage, error)
	Find(context.Context, string, string, []Probe, time.Time) ([]Pass, error)
	Publish(context.Context, string, Envelope, Origin, time.Time) error
	Use(context.Context, string, Usage, func(map[string]struct{}, time.Time) error) error
	Contradict(context.Context, string, string, string, Origin, time.Time) error
	Reserve(context.Context, string, string, int64, *int64, time.Time) (UploadReservation, error)
	Reservation(context.Context, string, string, time.Time) (UploadReservation, error)
}
type SignedURL struct {
	Exists  bool              `json:"exists"`
	URL     *string           `json:"url"`
	Headers map[string]string `json:"headers"`
}
type Blobs interface {
	Retain(context.Context, string, string, time.Time) (bool, error)
	Missing(context.Context, string, string, UploadReservation) (SignedURL, error)
	Finalize(context.Context, string, string, UploadReservation) error
	Get(context.Context, string, string) (SignedURL, error)
	Read(context.Context, string, string, int64) ([]byte, error)
}
