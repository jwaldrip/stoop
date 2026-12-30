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

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/publicrepo"
)

var (
	keyPattern         = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,250}$`)
	sealedKeyPattern   = regexp.MustCompile(`^sk1-[0-9a-f]{64}$`)
	hashPattern        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sigPattern         = regexp.MustCompile(`^s-[0-9a-f]{64}$`)
	pathsetPattern     = regexp.MustCompile(`^ps-[0-9a-f]{64}$`)
	contentPattern     = regexp.MustCompile(`^c-[0-9a-f]{64}$`)
	environmentPattern = regexp.MustCompile(`^je-[0-9a-f]{64}$`)
)

// Handler exposes only data belonging to the verified token's tenant.
type Handler struct {
	Enabled   bool
	Sealed    bool
	Idle      time.Duration
	Verifier  Verifier
	Index     Index
	Blobs     Blobs
	Allowlist map[string]*int64 // A present tenant with a nil limit has no byte quota.
	Open      bool              // Admit unlisted tenants on the open terms.
	OpenQuota int64             // Upload bytes each may reserve over ten dates; 0 keeps the default.
	// Release names the providers whose public projects may be given a
	// hosted key. Public answers for the providers that sign no visibility.
	Release map[ciauth.Provider]bool
	Public  publicrepo.Check
	// Reports checks that a token is the reports service's own, which may pin
	// sources. Nil serves no pins.
	Reports    func(context.Context, string) error
	settled    sync.Map        // Tenants whose custody is known to be settled.
	Deny       map[string]bool // Tenants refused even when listed.
	Tenants    Tenants         // Serves /v1/session and pins sources when set.
	Meter      *Meter          // Counts each tenant's use and enforces its limits when set.
	Now        func() time.Time
	pause      func(context.Context, time.Duration) error
	mu         sync.Mutex
	waiters    int
	proofSlots chan struct{}
}

// readRoutes are all that a read-only job may call.
var readRoutes = map[string]bool{
	sessionPath: true, "/v1/pathsets": true, "/v1/passes:candidates": true, batchCandidatesPath: true,
	"/v1/passes:find": true, "/v1/blobs:get": true, receiptBatchPath: true,
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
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
	if r.URL.Path == PinPath {
		h.pin(w, r)
		return
	}
	if blobs, ok := h.Blobs.(*GCS); ok && blobs.Sealed != h.Sealed {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || len(values[0]) > 8200 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	id, err := h.Verifier.Verify(ctx, strings.TrimPrefix(values[0], "Bearer "))
	now := h.now()
	if errors.Is(err, oidc.ErrInvalid) || (err == nil && id.ExpiresAt <= now.Unix()) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if errors.Is(err, ciauth.ErrUntrusted) {
		refuse(w, http.StatusForbidden, "untrusted")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	quota, ok := h.terms(id.Tenant)
	if !ok {
		refuse(w, http.StatusNotFound, "tenant")
		return
	}
	if quota != nil && *quota <= 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if id.RunAttempt <= 0 || id.RunID == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !id.Trusted && !readRoutes[r.URL.Path] {
		refuse(w, http.StatusForbidden, "untrusted")
		return
	}
	if h.Meter != nil {
		_, listed := h.Allowlist[id.Tenant]
		admitted, limits, ok, err := h.Meter.Admit(ctx, id.Tenant, !listed, Owner{string(id.Provider), id.Issuer, id.OwnerID}, r.URL.Path == "/v1/contradictions")
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer h.Meter.FlushDue()
		if !ok {
			refuse(w, http.StatusTooManyRequests, "quota")
			return
		}
		ctx = admitted
		if limits.QuotaBytes > 0 {
			quota = &limits.QuotaBytes
		}
		counted := &meteredWriter{ResponseWriter: w}
		w = counted
		defer func() { charge(ctx, Tally{DownloadBytes: counted.size}) }()
	}
	// Decode before admission only where the body determines its cost or
	// queue. Invalid requests still spend one ordinary unit.
	var veto struct {
		Key       string `json:"key"`
		Signature string `json:"signature"`
	}
	var entries []candidateQuery
	var receiptJobs []receiptID
	var status int
	isVeto := r.Method == http.MethodPost && r.URL.Path == "/v1/contradictions"
	isBatch := r.Method == http.MethodPost && r.URL.Path == batchCandidatesPath
	isReceiptBatch := r.Method == http.MethodPost && r.URL.Path == receiptBatchPath
	if isVeto {
		status = decodeStatus(w, r, &veto)
		if status == 0 && (!h.validKey(veto.Key) || !sigPattern.MatchString(veto.Signature)) {
			status = http.StatusBadRequest
		}
	} else if isBatch {
		entries, status = h.decodeBatch(w, r)
	} else if isReceiptBatch {
		receiptJobs, status = h.decodeReceiptBatch(w, r)
	}
	if isVeto || isBatch || isReceiptBatch {
		now = h.now()
		if id.ExpiresAt <= now.Unix() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if isVeto && status != 0 {
		// Only a valid contradiction can use the reserved wait slot.
		if code := admissionStatus(h.Index.Allow(ctx, id.Tenant, now)); code != 0 {
			status = code
		}
		w.WriteHeader(status)
		return
	}
	units := max(1, len(entries))
	if isReceiptBatch {
		units = max(1, (len(receiptJobs)+15)/16)
	}
	now, code := h.admit(ctx, r, id, now, units)
	if (isBatch || isReceiptBatch) && ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if code == http.StatusTooManyRequests {
		refuse(w, code, "admission")
		return
	}
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if h.Tenants != nil && r.URL.Path == sessionPath {
		h.session(ctx, w, r, id, now)
		return
	}
	// Buildkite signs no repository and names a fork only by its branch, so
	// the hosted service takes its writes after a session has settled custody.
	if h.Tenants != nil && id.Provider == ciauth.Buildkite && !readRoutes[r.URL.Path] {
		ok, err := h.enrolled(ctx, id.Tenant)
		if err != nil {
			replyError(w, err)
			return
		}
		if !ok {
			refuse(w, http.StatusForbidden, "custody")
			return
		}
	}
	if isBatch {
		h.batchCandidates(ctx, w, id.Tenant, entries, now)
		return
	}
	origin := Origin{RepositoryID: id.Tenant, Repository: id.Repository, RunID: id.RunID, RunAttempt: id.RunAttempt, Provider: id.Provider, Issuer: id.Issuer, JobID: id.JobID, ConfigRef: id.Config, JobWorkflowRef: id.JobWorkflowRef, WorkflowSHA: id.WorkflowSHA, Event: id.Event, Ref: id.Ref, SHA: id.SHA, Actor: id.Actor}
	if isReceiptBatch {
		h.readReceipts(ctx, w, origin, receiptJobs, now)
		return
	}
	if isVeto {
		if err := h.Index.Contradict(ctx, id.Tenant, veto.Key, veto.Signature, origin, now); err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.route(ctx, w, r, id.Tenant, quota, origin, now)
}

// All normal operations compete for the same refills. Giving only candidate
// reads a queue would let them starve publication. A veto may wait behind
// an already full ordinary queue without borrowing any extra tokens.
const (
	ordinaryWait = time.Second
	vetoWait     = 2 * time.Second
	// The managed instance has ten request slots. Keep one for vetoes
	// and one for requests such as skip notices that never queue.
	ordinarySlots = 8
)

type rateReservations interface {
	reserveRate(context.Context, string, time.Time, int, time.Duration, func() bool) (time.Time, bool, error)
}

func queueLimit(r *http.Request) time.Duration {
	if r.Method == http.MethodPut && r.URL.Path == "/v1/passes" {
		return ordinaryWait
	}
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/v1/contradictions":
			return vetoWait
		case sessionPath, "/v1/pathsets", "/v1/passes:candidates", batchCandidatesPath, "/v1/passes:find",
			receiptPath, receiptBatchPath, "/v1/blobs:missing", "/v1/blobs:finalize", "/v1/blobs:get":
			return ordinaryWait
		}
	}
	return 0
}

func (h *Handler) admit(ctx context.Context, r *http.Request, id ciauth.Identity, now time.Time, units int) (time.Time, int) {
	if r.URL.Path == "/v1/passes:use" {
		return now, admissionStatus(h.Index.AllowUse(ctx, id.Tenant, now))
	}
	index, supportsWait := h.Index.(rateReservations)
	limit := queueLimit(r)
	slots := ordinarySlots
	if limit == vetoWait {
		slots++
	}
	limit = min(limit, time.Unix(id.ExpiresAt, 0).Sub(now)-time.Nanosecond)
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline))
	}
	if units == 1 && (!supportsWait || limit <= 0) {
		return now, admissionStatus(h.Index.Allow(ctx, id.Tenant, now))
	}
	if !supportsWait {
		// A multi-key request needs one atomic reservation for every page.
		return now, http.StatusServiceUnavailable
	}
	// Immediate admissions never occupy a wait slot. A transaction retry
	// for this request reuses the same slot, including on an aborted write.
	held := false
	claim := func() bool {
		if !held {
			held = h.tryWaiter(slots)
		}
		return held
	}
	defer func() {
		if held {
			h.mu.Lock()
			h.waiters--
			h.mu.Unlock()
		}
	}()

	start, allowed, err := index.reserveRate(ctx, id.Tenant, now, units, limit, claim)
	if code := admissionStatus(allowed, err); code != 0 {
		return now, code
	}
	// The transaction is over. Wait only the remaining time, without
	// holding a lock. A canceled client forfeits its reserved slot.
	if delay := start.Sub(h.now()); delay > 0 {
		if h.pause != nil {
			err = h.pause(ctx, delay)
		} else {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
			}
		}
	}
	now = h.now()
	if err != nil || ctx.Err() != nil || now.Before(start) {
		return now, http.StatusServiceUnavailable
	}
	if id.ExpiresAt <= now.Unix() {
		return now, http.StatusUnauthorized
	}
	return now, 0
}

func (h *Handler) tryWaiter(slots int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.waiters >= slots {
		return false
	}
	h.waiters++
	return true
}

func admissionStatus(allowed bool, err error) int {
	if err != nil {
		return http.StatusServiceUnavailable
	}
	if !allowed {
		return http.StatusTooManyRequests
	}
	return 0
}

func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	if status := decodeStatus(w, r, target); status != 0 {
		w.WriteHeader(status)
		return false
	}
	return true
}

func decodeStatus(w http.ResponseWriter, r *http.Request, target any) int {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodySize)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return http.StatusBadRequest
	}
	return 0
}

const (
	batchCandidatesPath = "/v1/passes:batchCandidates"
	maxBatchKeys        = 16
	batchConcurrency    = 4
	maxBatchResponse    = 8 << 20 // Relay frame limit.
)

type candidateQuery struct {
	Key         string  `json:"key"`
	Cursor      *string `json:"cursor"`
	Environment string  `json:"environment,omitempty"`
}

func (h *Handler) validQuery(q candidateQuery) bool {
	return h.validKey(q.Key) && (q.Cursor == nil || sigPattern.MatchString(*q.Cursor)) && (q.Environment == "" || environmentPattern.MatchString(q.Environment))
}

func (h *Handler) decodeBatch(w http.ResponseWriter, r *http.Request) ([]candidateQuery, int) {
	var req struct {
		Entries []candidateQuery `json:"entries"`
	}
	if r.ContentLength > MaxBodySize {
		return nil, http.StatusRequestEntityTooLarge
	}
	if status := decodeStatus(w, r, &req); status != 0 {
		return nil, status
	}
	if len(req.Entries) == 0 || len(req.Entries) > maxBatchKeys {
		return nil, http.StatusBadRequest
	}
	seen := make(map[string]bool, len(req.Entries))
	for _, q := range req.Entries {
		if !h.validQuery(q) || seen[q.Key] {
			return nil, http.StatusBadRequest
		}
		seen[q.Key] = true
	}
	return req.Entries, 0
}

func (h *Handler) candidatePage(ctx context.Context, repo string, q candidateQuery, now time.Time) (any, error) {
	cursor := ""
	if q.Cursor != nil {
		cursor = *q.Cursor
	}
	var page CandidatePage
	var err error
	if q.Environment == "" {
		page, err = h.Index.Candidates(ctx, repo, q.Key, cursor, now)
	} else if !h.Sealed {
		return nil, ErrInvalid
	} else if index, ok := h.Index.(interface {
		CandidatesEnvironment(context.Context, string, string, string, string, time.Time) (CandidatePage, error)
	}); ok {
		page, err = index.CandidatesEnvironment(ctx, repo, q.Key, cursor, q.Environment, now)
	} else {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if h.Sealed {
		return sealedCandidatePage(page, repo), nil
	}
	return page, nil
}

func (h *Handler) batchCandidates(ctx context.Context, w http.ResponseWriter, repo string, entries []candidateQuery, now time.Time) {
	// The client refuses unknown fields: echo only the identity, never the
	// environment the query carried.
	type result struct {
		Key     string  `json:"key"`
		Cursor  *string `json:"cursor"`
		Page    any     `json:"page,omitempty"`
		Refusal string  `json:"refusal,omitempty"`
	}
	results := make([]result, len(entries))
	jobs := make(chan int, len(entries))
	for i := range entries {
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(batchConcurrency, len(entries)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				row := &results[i]
				row.Key, row.Cursor = entries[i].Key, entries[i].Cursor
				page, err := h.candidatePage(ctx, repo, entries[i], now)
				switch {
				case err == nil:
					row.Page = page
				case errors.Is(err, ErrInvalid):
					row.Refusal = "invalid"
				default:
					row.Refusal = "unavailable"
				}
			}
		})
	}
	workers.Wait()
	if ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// Commit no response bytes until the whole batch fits and is still live.
	body, err := json.Marshal(struct {
		Results []result `json:"results"`
	}{results})
	if err != nil || len(body) > maxBatchResponse || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// candidateCheckout is a response-only projection of verified producer claims.
// It is never persisted or included in find responses.
type candidateCheckout struct {
	SHA   string `json:"sha"`
	JobID string `json:"job_id"`
}

type candidateProducerResponse struct {
	Producer
	PRCheckout *candidateCheckout `json:"pr_checkout,omitempty"`
}

type candidateReuseResponse struct {
	Origin    Origin            `json:"origin"`
	ProofHash string            `json:"proof_hash"`
	Checkout  candidateCheckout `json:"checkout"`
}

type candidateResponse struct {
	Pass
	Pathset          Pathset                     `json:"pathset"`
	Content          string                      `json:"content"`
	Producers        []candidateProducerResponse `json:"producers,omitempty"`
	PRCheckout       *candidateCheckout          `json:"pr_checkout,omitempty"`
	RecordedCheckout *candidateCheckout          `json:"recorded_checkout,omitempty"`
	Reuses           []candidateReuseResponse    `json:"reuses,omitempty"`
	Witness          *WitnessResponse            `json:"witness,omitempty"`
}

type candidatePageResponse struct {
	Candidates []candidateResponse `json:"candidates"`
	NextCursor *string             `json:"next_cursor"`
}

var (
	prMergeRefPattern = regexp.MustCompile(`^refs/pull/[1-9][0-9]*/merge$`)
	prWorkflowPattern = regexp.MustCompile(`^[^/@]+/[^/@]+/\.github/workflows/[^/@]+\.ya?ml$`)
	prActorPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(\[bot\])?$`)
	prSHAPattern      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	positiveIDPattern = regexp.MustCompile(`^[1-9][0-9]*$`)
)

func checkoutForOrigin(origin Origin, tenant string) *candidateCheckout {
	if origin.Provider != ciauth.GitHub || origin.Issuer != "https://token.actions.githubusercontent.com" ||
		origin.RepositoryID != tenant || origin.Event != "pull_request" ||
		!prActorPattern.MatchString(origin.Actor) || strings.EqualFold(origin.Actor, "dependabot[bot]") ||
		!prMergeRefPattern.MatchString(origin.Ref) || !prSHAPattern.MatchString(origin.SHA) ||
		origin.SHA != origin.WorkflowSHA || !positiveIDPattern.MatchString(origin.JobID) {
		return nil
	}
	if _, err := strconv.ParseUint(origin.JobID, 10, 64); err != nil {
		return nil
	}
	workflow, ref, ok := strings.Cut(origin.ConfigRef, "@")
	if !ok || ref != origin.Ref || !prWorkflowPattern.MatchString(workflow) ||
		(origin.JobWorkflowRef != "" && origin.JobWorkflowRef != origin.ConfigRef) {
		return nil
	}
	return &candidateCheckout{SHA: origin.SHA, JobID: origin.JobID}
}

// replayCheckoutForOrigin admits any authenticated GitHub job of this
// repository. The event, branch and actor that ran the job do not matter: a
// pass is matched on its command, inputs and environment.
func replayCheckoutForOrigin(origin Origin, tenant string) *candidateCheckout {
	if origin.Provider != ciauth.GitHub || origin.Issuer != "https://token.actions.githubusercontent.com" ||
		origin.RepositoryID != tenant || !positiveIDPattern.MatchString(origin.RunID) ||
		origin.RunAttempt <= 0 || !positiveIDPattern.MatchString(origin.JobID) ||
		!prSHAPattern.MatchString(origin.SHA) {
		return nil
	}
	if _, err := strconv.ParseUint(origin.RunID, 10, 64); err != nil {
		return nil
	}
	if _, err := strconv.ParseUint(origin.JobID, 10, 64); err != nil {
		return nil
	}
	// The token's repository claim and workflow ref must agree.
	workflow, ref, ok := strings.Cut(origin.ConfigRef, "@")
	repository, _, hasPath := strings.Cut(workflow, "/.github/workflows/")
	if !ok || ref != origin.Ref || !prWorkflowPattern.MatchString(workflow) ||
		!hasPath || origin.Repository == "" || !strings.EqualFold(repository, origin.Repository) {
		return nil
	}
	// A reusable workflow from another repository runs that repository's steps.
	if origin.JobWorkflowRef != "" {
		called, _, inWorkflows := strings.Cut(origin.JobWorkflowRef, "/.github/workflows/")
		if !inWorkflows || !strings.EqualFold(called, repository) {
			return nil
		}
	}
	return &candidateCheckout{SHA: origin.SHA, JobID: origin.JobID}
}

// Legacy stored origins lack the repository name, but preserve the signed
// workflow ref. Bind it to the current witness's signed repository name.
func recordedCheckoutForOrigin(origin Origin, tenant, repository string) *candidateCheckout {
	if repository == "" || (origin.Repository != "" && !strings.EqualFold(origin.Repository, repository)) {
		return nil
	}
	origin.Repository = repository
	return replayCheckoutForOrigin(origin, tenant)
}

func sealedCandidatePage(page CandidatePage, tenant string) candidatePageResponse {
	result := candidatePageResponse{NextCursor: page.NextCursor}
	if page.Candidates != nil {
		result.Candidates = make([]candidateResponse, 0, len(page.Candidates))
	}
	for _, candidate := range page.Candidates {
		row := candidateResponse{
			Pass: candidate.Pass, Pathset: candidate.Pathset, Content: candidate.Content,
			PRCheckout: checkoutForOrigin(candidate.Origin, tenant), Witness: candidate.Witness,
		}
		for _, producer := range candidate.Producers {
			row.Producers = append(row.Producers, candidateProducerResponse{
				Producer: producer, PRCheckout: checkoutForOrigin(producer.Origin, tenant),
			})
		}
		if candidate.ContestedBy == nil {
			for _, reuse := range candidate.Reuses {
				checkout := replayCheckoutForOrigin(reuse.Origin, tenant)
				recorded := recordedCheckoutForOrigin(candidate.Origin, tenant, reuse.Origin.Repository)
				if checkout != nil && recorded != nil && reuse.ProofHash == candidate.ProofHash {
					row.RecordedCheckout = recorded
					row.Reuses = append(row.Reuses, candidateReuseResponse{
						Origin: reuse.Origin, ProofHash: reuse.ProofHash, Checkout: *checkout,
					})
				}
			}
		}
		result.Candidates = append(result.Candidates, row)
	}
	return result
}

func respond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		replyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// Mark only refusals known to precede any work by the route.
func refuse(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Refusal string `json:"refusal"`
	}{reason})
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
	case errors.Is(err, ErrCandidateLimit):
		http.Error(w, ErrCandidateLimit.Error(), http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
func bad(w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) }
func validKey(key string) bool  { return key != "." && key != ".." && keyPattern.MatchString(key) }
func (h *Handler) validKey(key string) bool {
	if h.Sealed {
		return sealedKeyPattern.MatchString(key)
	}
	return validKey(key)
}

// The marker is mandatory in sealed mode and forbidden in plain mode, even
// when supplied as false or null.
func (h *Handler) validBlobMode(marker json.RawMessage) bool {
	if !h.Sealed {
		return marker == nil
	}
	var sealed bool
	return marker != nil && json.Unmarshal(marker, &sealed) == nil && sealed
}

func validPathset(p Pathset) bool {
	return hashPattern.MatchString(p.BlobHash) && p.ID == "ps-"+p.BlobHash
}

// Verify one proof at a time so 64 MiB objects cannot multiply the service's
// memory use by its HTTP concurrency. A timed-out caller fails wide.
func (h *Handler) verifyProof(ctx context.Context, repo string, env *Envelope) error {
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
		Version uint64 `json:"v"`
		Proof   struct {
			Created uint64 `json:"created"`
			Log     *struct {
				Version uint64  `json:"v"`
				Object  *string `json:"object"`
				Size    uint64  `json:"size"`
				Bytes   uint64  `json:"bytes"`
				Elided  uint64  `json:"elided"`
			} `json:"log"`
		} `json:"proof"`
	}
	if json.Unmarshal(proof, &info) != nil || info.Version == 0 || info.Proof.Created != env.Created {
		return ErrInvalid
	}
	if env.RepairLogless {
		log := info.Proof.Log
		if log == nil || log.Version != 1 || log.Size > 8<<20 || log.Bytes > 4<<20 {
			return ErrInvalid
		}
		if log.Object == nil {
			if log.Size != 0 || log.Bytes != 0 || log.Elided != 0 {
				return ErrInvalid
			}
		} else {
			if !hashPattern.MatchString(*log.Object) || log.Size == 0 || log.Bytes == 0 {
				return ErrInvalid
			}
			data, err := h.Blobs.Read(ctx, repo, *log.Object, 8<<20)
			if err != nil {
				return err
			}
			if uint64(len(data)) != log.Size {
				return ErrInvalid
			}
		}
		env.logConfirmed = true
	}
	return nil
}

func (h *Handler) route(ctx context.Context, w http.ResponseWriter, r *http.Request, repo string, quota *int64, origin Origin, now time.Time) {
	method := http.MethodPost
	if r.URL.Path == "/v1/passes" {
		method = http.MethodPut
	}
	if r.Method != method {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case receiptPath:
		h.writeReceipt(ctx, w, r, origin, now)
	case "/v1/pathsets":
		var req struct {
			Key    string `json:"key"`
			Cursor string `json:"cursor"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !h.validKey(req.Key) || (req.Cursor != "" && !pathsetPattern.MatchString(req.Cursor)) {
			bad(w)
			return
		}
		page, err := h.Index.Pathsets(ctx, repo, req.Key, req.Cursor, now)
		if err == nil && req.Cursor == "" && len(page.Pathsets) == 0 && page.NextCursor == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		respond(w, page, err)
	case "/v1/passes:candidates":
		var req candidateQuery
		if !decode(w, r, &req) {
			return
		}
		if !h.validQuery(req) {
			bad(w)
			return
		}
		page, err := h.candidatePage(ctx, repo, req, now)
		respond(w, page, err)
	case "/v1/passes:find":
		var req struct {
			Key    string  `json:"key"`
			Probes []Probe `json:"probes"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !h.validKey(req.Key) || len(req.Probes) > 16 {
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
		if err == nil && found == nil {
			found = []Pass{}
		}
		respond(w, struct {
			Passes []Pass `json:"passes"`
		}{found}, err)
	case "/v1/passes:use":
		var req Usage
		if !decode(w, r, &req) {
			return
		}
		if !h.validKey(req.Key) || !sigPattern.MatchString(req.Signature) || !hashPattern.MatchString(req.ProofHash) || (req.Environment != "" && !environmentPattern.MatchString(req.Environment)) {
			bad(w)
			return
		}
		req.idle, req.now = idleWindow(h.Idle), h.now
		if h.Sealed && req.Replay && req.Environment != "" && replayCheckoutForOrigin(origin, repo) != nil {
			req.witness = &origin
		}
		if h.Sealed && req.Replay && replayCheckoutForOrigin(origin, repo) != nil {
			req.reuse = &origin
		}
		err := h.Index.Use(ctx, repo, req, func(hashes map[string]struct{}, until time.Time) error {
			return h.retainAll(ctx, repo, hashes, until)
		})
		if err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/passes":
		var wire struct {
			Envelope
			Blobs         json.RawMessage `json:"blobs"`
			RepairLogless json.RawMessage `json:"repair_logless"`
			SealedProof   json.RawMessage `json:"sealed_proof"`
			SealedPathset json.RawMessage `json:"sealed_pathset"`
		}
		if !decode(w, r, &wire) {
			return
		}
		env := wire.Envelope
		env.sealed, env.idle = h.Sealed, idleWindow(h.Idle)
		var proof, pathset string
		if h.Sealed {
			if wire.RepairLogless != nil || json.Unmarshal(wire.SealedProof, &proof) != nil || json.Unmarshal(wire.SealedPathset, &pathset) != nil || !hashPattern.MatchString(proof) || !hashPattern.MatchString(pathset) {
				bad(w)
				return
			}
		} else {
			proof, pathset = env.ProofHash, env.Pathset.BlobHash
			if wire.SealedProof != nil || wire.SealedPathset != nil || (wire.RepairLogless != nil && json.Unmarshal(wire.RepairLogless, &env.RepairLogless) != nil) {
				bad(w)
				return
			}
		}
		if !h.validKey(env.Key) || !sigPattern.MatchString(env.Signature) || !validPathset(env.Pathset) || !contentPattern.MatchString(env.Content) || !hashPattern.MatchString(env.ProofHash) || (env.Environment != "" && !environmentPattern.MatchString(env.Environment)) || env.Created > uint64(now.Unix()+600) || env.Created < uint64(now.Unix()-600) || (env.DurationMS != nil && *env.DurationMS > 1<<63-1) {
			bad(w)
			return
		}
		hashes := env.trackBlobs(wire.Blobs, proof, pathset)
		if hashes == nil {
			bad(w)
			return
		}
		if !h.Sealed {
			if err := h.verifyProof(ctx, repo, &env); err != nil {
				replyError(w, err)
				return
			}
		}
		// Probes only bridge the upload. Protect this publication even if
		// the upload ran on another revision or crossed a UTC boundary.
		env.protected = now.Add(env.idle)
		if len(hashes) > maxRenewableBlobs {
			env.protected = now.Add(Retention)
		}
		if err := h.retainAll(ctx, repo, hashes, env.protected); err != nil {
			replyError(w, err)
			return
		}
		if err := h.Index.Publish(ctx, repo, env, origin, now); err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/blobs:missing":
		var req struct {
			Hash   string          `json:"hash"`
			Size   int64           `json:"size"`
			Sealed json.RawMessage `json:"sealed"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !h.validBlobMode(req.Sealed) || !hashPattern.MatchString(req.Hash) || req.Size < 0 || (h.Sealed && req.Size < 40) {
			bad(w)
			return
		}
		if req.Size > MaxBlobSize {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		exists, err := h.Blobs.Retain(ctx, repo, req.Hash, now.Add(uploadBridge))
		if err != nil {
			replyError(w, err)
			return
		}
		if exists {
			respond(w, SignedURL{Exists: true, Headers: map[string]string{}}, nil)
			return
		}
		reservation, err := h.Index.Reserve(ctx, repo, req.Hash, req.Size, quota, now)
		if err != nil {
			replyError(w, err)
			return
		}
		result, err := h.Blobs.Missing(ctx, repo, req.Hash, reservation)
		respond(w, result, err)
	case "/v1/blobs:finalize":
		var req struct {
			Hash   string          `json:"hash"`
			Sealed json.RawMessage `json:"sealed"`
			Digest json.RawMessage `json:"digest"`
		}
		if !decode(w, r, &req) {
			return
		}
		var digest string
		if !h.validBlobMode(req.Sealed) || !hashPattern.MatchString(req.Hash) ||
			(h.Sealed && (json.Unmarshal(req.Digest, &digest) != nil || !hashPattern.MatchString(digest))) ||
			(!h.Sealed && req.Digest != nil) {
			bad(w)
			return
		}
		size, err := h.Index.Reservation(ctx, repo, req.Hash, now)
		if errors.Is(err, ErrNotFound) {
			// A promoted object stays idempotent after its reservation expires.
			var exists bool
			exists, err = h.Blobs.Retain(ctx, repo, req.Hash, now.Add(uploadBridge))
			if err == nil && !exists {
				err = ErrNotFound
			}
		} else if err == nil {
			if h.Sealed {
				finalizer, ok := h.Blobs.(interface {
					FinalizeSealed(context.Context, string, string, string, UploadReservation) error
				})
				if !ok {
					err = errors.New("sealed finalizer unavailable")
				} else {
					err = finalizer.FinalizeSealed(ctx, repo, req.Hash, digest, size)
				}
			} else {
				err = h.Blobs.Finalize(ctx, repo, req.Hash, size)
			}
		}
		if err != nil {
			replyError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/blobs:get":
		var req struct {
			Hash   string          `json:"hash"`
			Sealed json.RawMessage `json:"sealed"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !h.validBlobMode(req.Sealed) || !hashPattern.MatchString(req.Hash) {
			bad(w)
			return
		}
		result, err := h.Blobs.Get(ctx, repo, req.Hash)
		if errors.Is(err, ErrQuota) {
			refuse(w, http.StatusTooManyRequests, "quota")
			return
		}
		respond(w, result, err)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
