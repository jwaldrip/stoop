package passes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"cloud.google.com/go/firestore"
)

const (
	receiptPath      = "/v1/receipts"
	receiptBatchPath = "/v1/receipts:batchGet"
	maxReceiptJobs   = 256
	minReceiptSize   = 41
	maxReceiptSize   = 16384
)

type receiptID struct {
	RunID      string `json:"run_id"`
	RunAttempt uint64 `json:"run_attempt"`
	JobID      string `json:"job_id"`
}

type receiptResult struct {
	receiptID
	SHA     string `json:"sha,omitempty"`
	Receipt string `json:"receipt,omitempty"`
	Refusal string `json:"refusal,omitempty"`
}

type receiptStore interface {
	putReceipt(context.Context, string, receiptID, string, string, time.Time) error
	getReceipts(context.Context, string, []receiptID, time.Time) ([]receiptResult, error)
}

func (id receiptID) valid() bool {
	if !positiveIDPattern.MatchString(id.RunID) || !positiveIDPattern.MatchString(id.JobID) || id.RunAttempt == 0 {
		return false
	}
	_, runErr := strconv.ParseUint(id.RunID, 10, 64)
	_, jobErr := strconv.ParseUint(id.JobID, 10, 64)
	return runErr == nil && jobErr == nil
}

func validReceipt(value string) bool {
	// The length bound prevents oversized allocations before decoding.
	if len(value) > base64.RawURLEncoding.EncodedLen(maxReceiptSize) {
		return false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(data) >= minReceiptSize && len(data) <= maxReceiptSize && base64.RawURLEncoding.EncodeToString(data) == value
}

// JSON's normal struct decoder accepts duplicate and case-insensitive fields.
// Both are ambiguous on this security-sensitive protocol, so reject them.
func uniqueJSON(d *json.Decoder) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			s, ok := key.(string)
			if !ok || seen[s] {
				return ErrInvalid
			}
			seen[s] = true
			if err := uniqueJSON(d); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := uniqueJSON(d); err != nil {
				return err
			}
		}
	default:
		return ErrInvalid
	}
	_, err = d.Token()
	return err
}

func exactFields(raw json.RawMessage, expected ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(expected) {
		return false
	}
	for _, field := range expected {
		if _, ok := fields[field]; !ok {
			return false
		}
	}
	return true
}

func decodeReceiptJSON(w http.ResponseWriter, r *http.Request, target any) (json.RawMessage, int) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodySize)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, http.StatusRequestEntityTooLarge
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if uniqueJSON(d) != nil {
		return nil, http.StatusBadRequest
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, http.StatusBadRequest
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil {
		return nil, http.StatusBadRequest
	}
	return data, 0
}

func (h *Handler) decodeReceiptBatch(w http.ResponseWriter, r *http.Request) ([]receiptID, int) {
	var req struct {
		Sealed bool        `json:"sealed"`
		Jobs   []receiptID `json:"jobs"`
	}
	raw, code := decodeReceiptJSON(w, r, &req)
	if code != 0 {
		return nil, code
	}
	if !h.Sealed || !req.Sealed || !exactFields(raw, "sealed", "jobs") || len(req.Jobs) == 0 || len(req.Jobs) > maxReceiptJobs {
		return nil, http.StatusBadRequest
	}
	var fields struct {
		Jobs []json.RawMessage `json:"jobs"`
	}
	if json.Unmarshal(raw, &fields) != nil {
		return nil, http.StatusBadRequest
	}
	seen := make(map[receiptID]bool, len(req.Jobs))
	for i, id := range req.Jobs {
		if !exactFields(fields.Jobs[i], "run_id", "run_attempt", "job_id") || !id.valid() || seen[id] {
			return nil, http.StatusBadRequest
		}
		seen[id] = true
	}
	return req.Jobs, 0
}

func (h *Handler) writeReceipt(ctx context.Context, w http.ResponseWriter, r *http.Request, origin Origin, now time.Time) {
	var req struct {
		Sealed  bool   `json:"sealed"`
		Receipt string `json:"receipt"`
	}
	raw, code := decodeReceiptJSON(w, r, &req)
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	checkout := replayCheckoutForOrigin(origin, origin.RepositoryID)
	if !h.Sealed || !req.Sealed || !exactFields(raw, "sealed", "receipt") || !validReceipt(req.Receipt) || checkout == nil {
		bad(w)
		return
	}
	store, ok := h.Index.(receiptStore)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	id := receiptID{RunID: origin.RunID, RunAttempt: uint64(origin.RunAttempt), JobID: origin.JobID}
	if err := store.putReceipt(ctx, origin.RepositoryID, id, checkout.SHA, req.Receipt, now); err != nil {
		replyError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) readReceipts(ctx context.Context, w http.ResponseWriter, origin Origin, jobs []receiptID, now time.Time) {
	if !h.Sealed || replayCheckoutForOrigin(origin, origin.RepositoryID) == nil {
		bad(w)
		return
	}
	store, ok := h.Index.(receiptStore)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	results, err := store.getReceipts(ctx, origin.RepositoryID, jobs, now)
	if err != nil || len(results) != len(jobs) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(struct {
		Results []receiptResult `json:"results"`
	}{results})
	if err != nil || len(body) > maxBatchResponse || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

type storedReceipt struct {
	SHA      string    `firestore:"sha"`
	Receipt  string    `firestore:"receipt"`
	ExpireAt time.Time `firestore:"expire_at"`
}

func receiptData(data map[string]interface{}) (storedReceipt, error) {
	var item storedReceipt
	if len(data) != 3 {
		return item, ErrInvalid
	}
	var ok bool
	item.SHA, ok = data["sha"].(string)
	if !ok || !prSHAPattern.MatchString(item.SHA) {
		return item, ErrInvalid
	}
	item.Receipt, ok = data["receipt"].(string)
	if !ok || !validReceipt(item.Receipt) {
		return item, ErrInvalid
	}
	item.ExpireAt, ok = data["expire_at"].(time.Time)
	if !ok || item.ExpireAt.IsZero() {
		return item, ErrInvalid
	}
	return item, nil
}

func (s *Firestore) receiptRef(repo string, id receiptID) *firestore.DocumentRef {
	return s.repo(repo).Collection("receipts").Doc(id.JobID).Collection("passes").Doc(id.RunID + "-" + strconv.FormatUint(id.RunAttempt, 10))
}

func (s *Firestore) putReceipt(ctx context.Context, repo string, id receiptID, sha, value string, now time.Time) error {
	if !id.valid() || !prSHAPattern.MatchString(sha) || !validReceipt(value) {
		return ErrInvalid
	}
	ref := s.receiptRef(repo, id)
	return s.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		snap, err := tx.Get(ref)
		if notFound(err) {
			return tx.Create(ref, storedReceipt{SHA: sha, Receipt: value, ExpireAt: now.Add(Retention)})
		}
		if err != nil {
			return err
		}
		old, err := receiptData(snap.Data())
		if err != nil {
			return err
		}
		if old.ExpireAt.After(now.Add(Retention)) {
			return ErrInvalid
		}
		if old.SHA != sha || old.Receipt != value {
			return ErrConflict
		}
		return nil
	})
}

func (s *Firestore) getReceipts(ctx context.Context, repo string, ids []receiptID, now time.Time) ([]receiptResult, error) {
	refs := make([]*firestore.DocumentRef, len(ids))
	for i, id := range ids {
		if !id.valid() {
			return nil, ErrInvalid
		}
		refs[i] = s.receiptRef(repo, id)
	}
	snaps, err := s.Client.GetAll(ctx, refs)
	if err != nil {
		return nil, err
	}
	if len(snaps) != len(ids) {
		return nil, ErrInvalid
	}
	results := make([]receiptResult, len(ids))
	for i, snap := range snaps {
		results[i].receiptID = ids[i]
		if !snap.Exists() {
			continue
		}
		item, err := receiptData(snap.Data())
		if err != nil || item.ExpireAt.After(now.Add(Retention)) {
			results[i].Refusal = "unavailable"
			continue
		}
		if item.ExpireAt.After(now) {
			results[i].SHA, results[i].Receipt = item.SHA, item.Receipt
		}
	}
	return results, nil
}
