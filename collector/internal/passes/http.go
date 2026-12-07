package passes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

var (
	keyPattern     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,250}$`)
	hashPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sigPattern     = regexp.MustCompile(`^s-[0-9a-f]{64}$`)
	pathsetPattern = regexp.MustCompile(`^ps-[0-9a-f]{64}$`)
	contentPattern = regexp.MustCompile(`^c-[0-9a-f]{64}$`)
)

// Handler exposes only data belonging to the verified token's repository ID.
type Handler struct {
	Enabled    bool
	Verifier   Verifier
	Index      Index
	Blobs      Blobs
	Allowlist  map[string]bool
	Now        func() time.Time
	mu         sync.Mutex
	buckets    map[string]rateBucket
	proofSlots chan struct{}
}
type rateBucket struct {
	tokens float64
	last   time.Time
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

// The deployment limits this service to one instance. Each repository gets a
// burst of 60 requests and a sustained rate of 10 requests per second.
func (h *Handler) allow(repo string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.buckets == nil {
		h.buckets = make(map[string]rateBucket)
	}
	b, ok := h.buckets[repo]
	if !ok {
		b = rateBucket{tokens: 60, last: now}
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * 10
		if b.tokens > 60 {
			b.tokens = 60
		}
		b.last = now
	}
	if b.tokens < 1 {
		h.buckets[repo] = b
		return false
	}
	b.tokens--
	h.buckets[repo] = b
	return true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !h.Enabled {
		w.WriteHeader(http.StatusGone)
		return
	}
	if h.Verifier == nil || h.Index == nil || h.Blobs == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || len(values[0]) > 8200 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	now := h.now()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	id, err := h.Verifier.Verify(ctx, strings.TrimPrefix(values[0], "Bearer "))
	if errors.Is(err, oidc.ErrInvalid) || (err == nil && id.ExpiresAt <= now.Unix()) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !h.Allowlist[id.RepositoryID] {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	attempt, err := strconv.ParseInt(id.RunAttempt, 10, 64)
	if err != nil || attempt <= 0 || id.RunID == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !h.allow(id.RepositoryID, now) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	origin := Origin{RepositoryID: id.RepositoryID, RunID: id.RunID, RunAttempt: attempt, JobWorkflowRef: id.JobWorkflowRef, WorkflowSHA: id.WorkflowSHA, Event: id.EventName, Ref: id.Ref, SHA: id.SHA, Actor: id.Actor}
	h.route(ctx, w, r, id.RepositoryID, origin, now)
}

func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodySize)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return false
	}
	if err := d.Decode(new(any)); err != io.EOF {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	return true
}
func respond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		replyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func replyError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	case errors.Is(err, ErrNotFound):
		w.WriteHeader(http.StatusNotFound)
	case errors.Is(err, ErrInvalid):
		w.WriteHeader(http.StatusUnprocessableEntity)
	case errors.Is(err, ErrConflict):
		w.WriteHeader(http.StatusConflict)
	case errors.Is(err, ErrQuota):
		w.WriteHeader(http.StatusTooManyRequests)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
func bad(w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) }
func validKey(key string) bool  { return key != "." && key != ".." && keyPattern.MatchString(key) }
func validPathset(p Pathset) bool {
	if !pathsetPattern.MatchString(p.ID) || len(p.Paths) > 8192 {
		return false
	}
	for i, e := range p.Paths {
		if len(e.Path) == 0 || len(e.Path) > 4096 || strings.IndexByte(e.Path, 0) >= 0 {
			return false
		}
		if i > 0 {
			prev := p.Paths[i-1]
			if prev.Path > e.Path || (prev.Path == e.Path && (prev.Listed || !e.Listed)) {
				return false
			}
		}
	}
	return true
}

// Verify one proof at a time so 64 MiB objects cannot multiply the service's
// memory use by its HTTP concurrency. A timed-out caller fails wide.
func (h *Handler) verifyProof(ctx context.Context, repo string, env Envelope) error {
	h.mu.Lock()
	if h.proofSlots == nil {
		h.proofSlots = make(chan struct{}, 1)
	}
	slots := h.proofSlots
	h.mu.Unlock()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	proof, err := h.Blobs.Read(ctx, repo, env.ProofHash, MaxBlobSize)
	if err != nil {
		return err
	}
	var info struct {
		Created uint64 `json:"created"`
	}
	if json.Unmarshal(proof, &info) != nil || info.Created != env.Created {
		return ErrInvalid
	}
	return nil
}

func (h *Handler) route(ctx context.Context, w http.ResponseWriter, r *http.Request, repo string, origin Origin, now time.Time) {
	method := http.MethodPost
	if r.URL.Path == "/v1/passes" {
		method = http.MethodPut
	}
	if r.Method != method {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/v1/pathsets":
		var req struct {
			Key string `json:"key"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !validKey(req.Key) {
			bad(w)
			return
		}
		sets, err := h.Index.Pathsets(ctx, repo, req.Key, now)
		if err == nil && len(sets) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		respond(w, struct {
			Pathsets []Pathset `json:"pathsets"`
		}{sets}, err)
	case "/v1/passes:find":
		var req struct {
			Key    string  `json:"key"`
			Probes []Probe `json:"probes"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !validKey(req.Key) || len(req.Probes) > 16 {
			bad(w)
			return
		}
		for _, p := range req.Probes {
			if !pathsetPattern.MatchString(p.Pathset) || !contentPattern.MatchString(p.Content) {
				bad(w)
				return
			}
		}
		found, err := h.Index.Find(ctx, repo, req.Key, req.Probes, now)
		if err == nil && len(found) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		respond(w, struct {
			Passes []Pass `json:"passes"`
		}{found}, err)
	case "/v1/passes":
		var env Envelope
		if !decode(w, r, &env) {
			return
		}
		if !validKey(env.Key) || !sigPattern.MatchString(env.Signature) || !validPathset(env.Pathset) || !contentPattern.MatchString(env.Content) || !hashPattern.MatchString(env.ProofHash) || env.Created > uint64(now.Unix()+600) || env.Created < uint64(now.Unix()-600) || (env.DurationMS != nil && *env.DurationMS > 1<<63-1) {
			bad(w)
			return
		}
		if err := h.verifyProof(ctx, repo, env); err != nil {
			replyError(w, err)
			return
		}
		if err := h.Index.Publish(ctx, repo, env, origin, now); err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/contradictions":
		var req struct {
			Key       string `json:"key"`
			Signature string `json:"signature"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !validKey(req.Key) || !sigPattern.MatchString(req.Signature) {
			bad(w)
			return
		}
		if err := h.Index.Contradict(ctx, repo, req.Key, req.Signature, origin, now); err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/blobs:missing":
		var req struct {
			Hash string `json:"hash"`
			Size int64  `json:"size"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !hashPattern.MatchString(req.Hash) || req.Size < 0 {
			bad(w)
			return
		}
		if req.Size > MaxBlobSize {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		result, err := h.Blobs.Missing(ctx, repo, req.Hash, req.Size)
		if err == nil && !result.Exists {
			err = h.Index.Reserve(ctx, repo, req.Hash, req.Size, now)
		}
		respond(w, result, err)
	case "/v1/blobs:finalize":
		var req struct {
			Hash string `json:"hash"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !hashPattern.MatchString(req.Hash) {
			bad(w)
			return
		}
		size, err := h.Index.Reservation(ctx, repo, req.Hash, now)
		if errors.Is(err, ErrNotFound) {
			// A promoted object stays idempotent after its reservation expires.
			_, err = h.Blobs.Get(ctx, repo, req.Hash)
		} else if err == nil {
			err = h.Blobs.Finalize(ctx, repo, req.Hash, size)
		}
		if err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/blobs:get":
		var req struct {
			Hash string `json:"hash"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !hashPattern.MatchString(req.Hash) {
			bad(w)
			return
		}
		result, err := h.Blobs.Get(ctx, repo, req.Hash)
		respond(w, result, err)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
