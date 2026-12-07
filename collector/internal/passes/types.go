// Package passes implements the repository-scoped shared pass service.
package passes

import (
	"context"
	"errors"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

const (
	MaxBlobSize = int64(64 << 20)
	RepoQuota   = int64(1 << 30)
	MaxBodySize = int64(1 << 20)
	Retention   = 7 * 24 * time.Hour
)

var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid request")
	ErrConflict = errors.New("conflict")
	ErrQuota    = errors.New("quota exhausted")
)

type PathEntry struct {
	Path   string `json:"path" firestore:"path"`
	Listed bool   `json:"listed" firestore:"listed"`
}
type Pathset struct {
	ID    string      `json:"id" firestore:"id"`
	Paths []PathEntry `json:"paths" firestore:"paths"`
}
type Probe struct {
	Pathset string `json:"pathset"`
	Content string `json:"content"`
}
type Origin struct {
	RepositoryID   string `json:"-" firestore:"repository_id"`
	RunID          string `json:"run_id" firestore:"run_id"`
	RunAttempt     int64  `json:"run_attempt" firestore:"run_attempt"`
	JobWorkflowRef string `json:"-" firestore:"job_workflow_ref"`
	WorkflowSHA    string `json:"-" firestore:"workflow_sha"`
	Event          string `json:"-" firestore:"event"`
	Ref            string `json:"-" firestore:"ref"`
	SHA            string `json:"-" firestore:"sha"`
	Actor          string `json:"-" firestore:"actor"`
}
type Envelope struct {
	Key        string  `json:"key"`
	Signature  string  `json:"signature"`
	Pathset    Pathset `json:"pathset"`
	Content    string  `json:"content"`
	ProofHash  string  `json:"proof_hash"`
	Created    uint64  `json:"created"`
	DurationMS *uint64 `json:"duration_ms"`
}
type Pass struct {
	Signature   string  `json:"signature" firestore:"signature"`
	ProofHash   string  `json:"proof_hash" firestore:"proof_hash"`
	Origin      Origin  `json:"origin" firestore:"origin"`
	ContestedBy *Origin `json:"contested_by" firestore:"contested_by"`
}

type Verifier interface {
	Verify(context.Context, string) (oidc.Identity, error)
}
type Index interface {
	Pathsets(context.Context, string, string, time.Time) ([]Pathset, error)
	Find(context.Context, string, string, []Probe, time.Time) ([]Pass, error)
	Publish(context.Context, string, Envelope, Origin, time.Time) error
	Contradict(context.Context, string, string, string, Origin, time.Time) error
	Reserve(context.Context, string, string, int64, time.Time) error
	Reservation(context.Context, string, string, time.Time) (int64, error)
}
type SignedURL struct {
	Exists  bool              `json:"exists"`
	URL     *string           `json:"url"`
	Headers map[string]string `json:"headers"`
}
type Blobs interface {
	Missing(context.Context, string, string, int64) (SignedURL, error)
	Finalize(context.Context, string, string, int64) error
	Get(context.Context, string, string) (SignedURL, error)
	Read(context.Context, string, string, int64) ([]byte, error)
}
