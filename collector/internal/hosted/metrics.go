package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/totals"
)

const (
	badgeURL    = "https://metrics.stoop.build/v1/repository-badge"
	totalsURL   = "https://metrics.stoop.build/v1/totals"
	metadataURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
	// The origin allows six seconds for an authenticated badge read and five
	// for totals. Include time for metadata, connection setup and cold starts.
	badgeReadTimeout         = 8 * time.Second
	totalsReadTimeout        = totals.MaxWait + 2*time.Second
	metricsDialTimeout       = 2 * time.Second
	totalsRetryDelay         = time.Second
	metricsMaxBody           = 64 << 10
	maxJSONInteger     int64 = 9007199254740991
)

type metricsReader struct {
	client      *http.Client
	reported    func(context.Context) (map[int64]TallyDay, error)
	now         func() time.Time
	mu          sync.Mutex
	cached      *totals.Response
	cachedUntil time.Time
	retryAfter  time.Time
	inflight    *totalsFlight
}

type totalsFlight struct {
	done   chan struct{}
	result *totals.Response
}

type badgeRead struct {
	snapshot *BadgeSnapshot
	ok       bool
}

// EnableMetrics installs a fixed-origin reader. Call before serving requests.
func (h *Handler) EnableMetrics() {
	h.metrics = &metricsReader{client: &http.Client{
		Transport:     &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: metricsDialTimeout}).DialContext, TLSHandshakeTimeout: metricsDialTimeout, ResponseHeaderTimeout: badgeReadTimeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, reported: h.reportedTotals, now: time.Now}
}

func boundedBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, metricsMaxBody+1))
	if err != nil || len(b) > metricsMaxBody {
		return nil, errors.New("invalid response")
	}
	return b, nil
}

// decodeObject rejects duplicate keys as well as missing, unknown or null fields.
// Struct decoding alone accepts both duplicate fields and absent zero values.
func decodeObject(raw []byte, target any, shape map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := readJSONValue(dec, 0)
	if err != nil {
		return err
	}
	if _, err = dec.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	if !matchesShape(value, shape) {
		return errors.New("invalid shape")
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(target)
}

func readJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("JSON too deep")
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if t != json.Delim('{') {
		return t, nil
	}
	m := make(map[string]any)
	for dec.More() {
		k, e := dec.Token()
		if e != nil {
			return nil, e
		}
		key, ok := k.(string)
		if !ok {
			return nil, errors.New("invalid key")
		}
		if _, exists := m[key]; exists {
			return nil, errors.New("duplicate key")
		}
		v, e := readJSONValue(dec, depth+1)
		if e != nil {
			return nil, e
		}
		m[key] = v
	}
	if t, err = dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errors.New("invalid object")
	}
	return m, nil
}

// A shape key prefixed with ? is optional. Present fields may never be null.
func matchesShape(value any, shape map[string]any) bool {
	m, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for key, child := range shape {
		optional := strings.HasPrefix(key, "?")
		key = strings.TrimPrefix(key, "?")
		v, exists := m[key]
		if !exists {
			if optional {
				continue
			}
			return false
		}
		if v == nil {
			return false
		}
		if nested, ok := child.(map[string]any); ok && !matchesShape(v, nested) {
			return false
		}
	}
	for key := range m {
		if _, ok := shape[key]; !ok {
			if _, ok = shape["?"+key]; !ok {
				return false
			}
		}
	}
	return true
}

func (m *metricsReader) repositoryBadge(parent context.Context, repoID string) badgeRead {
	// Repository IDs are canonical and came from the verified installation.
	id, err := strconv.ParseUint(repoID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != repoID {
		return badgeRead{}
	}
	ctx, cancel := context.WithTimeout(parent, badgeReadTimeout)
	defer cancel()
	q := url.Values{"audience": {badgeURL}, "format": {"full"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL+"?"+q.Encode(), nil)
	if err != nil {
		return badgeRead{}
	}
	req.Header.Set("Metadata-Flavor", "Google")
	res, err := m.client.Do(req)
	if err != nil {
		return badgeRead{}
	}
	body, err := boundedBody(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || len(body) == 0 || len(body) > 16384 || strings.ContainsAny(string(body), "\r\n") {
		return badgeRead{}
	}
	payload, _ := json.Marshal(struct {
		RepositoryID string `json:"repository_id"`
	}{repoID})
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, badgeURL, bytes.NewReader(payload))
	if err != nil {
		return badgeRead{}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Stoop-Service-Token", string(body))
	res, err = m.client.Do(req)
	if err != nil {
		return badgeRead{}
	}
	defer res.Body.Close()
	if !noStore(res.Header) {
		return badgeRead{}
	}
	if res.StatusCode == http.StatusNoContent {
		body, err := boundedBody(res.Body)
		return badgeRead{ok: err == nil && len(body) == 0}
	}
	if res.StatusCode != http.StatusOK {
		return badgeRead{}
	}
	body, err = boundedBody(res.Body)
	if err != nil {
		return badgeRead{}
	}
	var result struct {
		Snapshot BadgeSnapshot `json:"badge_snapshot"`
	}
	shape := map[string]any{"badge_snapshot": map[string]any{"as_of": nil, "jobs": nil, "net_saved_ms": nil}}
	if decodeObject(body, &result, shape) != nil || result.Snapshot.AsOf <= 0 || result.Snapshot.AsOf > maxBadgeAsOf || result.Snapshot.Jobs <= 0 || result.Snapshot.Jobs > maxJSONInteger || result.Snapshot.NetSavedMS > maxJSONInteger || result.Snapshot.NetSavedMS < -maxJSONInteger {
		return badgeRead{}
	}
	return badgeRead{snapshot: &result.Snapshot, ok: true}
}

func noStore(h http.Header) bool {
	for _, directive := range strings.Split(h.Get("Cache-Control"), ",") {
		if strings.EqualFold(strings.TrimSpace(directive), "no-store") {
			return true
		}
	}
	return false
}

func (m *metricsReader) publicTotals(parent context.Context) *totals.Response {
	if parent.Err() != nil {
		return nil
	}
	now := m.now()
	m.mu.Lock()
	if m.cached != nil && now.Before(m.cachedUntil) {
		v := *m.cached
		m.mu.Unlock()
		return &v
	}
	m.cached = nil
	if now.Before(m.retryAfter) {
		m.mu.Unlock()
		return nil
	}
	flight := m.inflight
	if flight == nil {
		flight = &totalsFlight{done: make(chan struct{})}
		m.inflight = flight
		go m.loadTotals(flight)
	}
	m.mu.Unlock()
	select {
	case <-parent.Done():
		return nil
	case <-flight.done:
		if parent.Err() != nil || flight.result == nil {
			return nil
		}
		v := *flight.result
		return &v
	}
}

// A shared request has its own deadline so one disconnected visitor cannot
// cancel the aggregate read for everyone else.
func (m *metricsReader) loadTotals(flight *totalsFlight) {
	ctx, cancel := context.WithTimeout(context.Background(), totalsReadTimeout)
	defer cancel()
	data := m.fetchTotals(ctx)
	if data != nil {
		days, err := m.reported(ctx)
		if err != nil || !includeReports(data, days) || !includePlanned(data, days) {
			data = nil
		}
	}
	now := m.now().UTC()
	expiry := snapshotExpiry(data, now)
	m.mu.Lock()
	if now.Before(expiry) {
		m.cached, m.cachedUntil = data, expiry
		m.retryAfter = time.Time{}
	} else {
		data = nil
		m.retryAfter = now.Add(totalsRetryDelay)
	}
	flight.result = data
	m.inflight = nil
	close(flight.done)
	m.mu.Unlock()
}

// Check at completion, not just when the job read started: Reports can
// finish folding the planner records on the next UTC day.
func snapshotExpiry(data *totals.Response, now time.Time) time.Time {
	if data == nil {
		return time.Time{}
	}
	asOf, err := time.Parse(time.RFC3339, data.AsOf)
	today := now.Format(time.DateOnly)
	if err != nil || asOf.After(now.Add(time.Minute)) || asOf.UTC().Format(time.DateOnly) != today ||
		data.Last30.To != today || data.Since.To != today || data.Last30.From != now.AddDate(0, 0, -29).Format(time.DateOnly) {
		return time.Time{}
	}
	expiry := now.Add(30 * time.Second)
	if stale := asOf.Add(time.Minute); stale.Before(expiry) {
		expiry = stale
	}
	if midnight := now.Truncate(24 * time.Hour).Add(24 * time.Hour); midnight.Before(expiry) {
		expiry = midnight
	}
	return expiry
}

func (m *metricsReader) fetchTotals(ctx context.Context) *totals.Response {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, totalsURL, nil)
	if err != nil {
		return nil
	}
	res, err := m.client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !noStore(res.Header) {
		return nil
	}
	body, err := boundedBody(res.Body)
	if err != nil {
		return nil
	}
	var data totals.Response
	if decodeObject(body, &data, totalsShape()) != nil || !validTotals(&data) {
		return nil
	}
	return &data
}

func totalsShape() map[string]any {
	metrics := func() map[string]any {
		return map[string]any{"checks": nil, "skipped": nil, "skipped_unknown": nil, "saved_ms": nil, "overhead_ms": nil, "net_saved_ms": nil, "largest_saved_ms": nil, "longest_unchanged_s": nil, "inputs_checked": nil}
	}
	period := func() map[string]any {
		v := metrics()
		v["from"], v["to"], v["?projects"], v["jobs"], v["jobs_skipping"] = nil, nil, nil, nil, nil
		v["developer"] = metrics()
		v["?timed"] = map[string]any{"jobs": nil, "checks": nil, "saved_ms": nil, "overhead_ms": nil, "net_saved_ms": nil, "baseline_ms": nil}
		v["?work"] = map[string]any{"jobs": nil, "baseline_ms": nil, "work_ms": nil}
		return v
	}
	last, since := period(), period()
	delete(last, "?projects")
	last["projects"] = nil
	since["complete"], since["complete_from"], since["unverified_days"], since["pending_days"] = nil, nil, nil, nil
	return map[string]any{"v": nil, "as_of": nil, "last_30_days": last, "since_launch": since}
}

func whole(values ...int64) bool {
	for _, v := range values {
		if v < 0 || v > maxJSONInteger {
			return false
		}
	}
	return true
}

func signed(v int64) bool { return v >= -maxJSONInteger && v <= maxJSONInteger }
func validDay(v string) bool {
	d, err := time.Parse("2006-01-02", v)
	return err == nil && d.Format("2006-01-02") == v
}

func validMetrics(m totals.Metrics) bool {
	return whole(m.Checks, m.Skipped, m.SkippedUnknown, m.SavedMS, m.OverheadMS, m.LargestSavedMS, m.LongestUnchangedS, m.InputsChecked) && signed(m.NetSavedMS) && m.Skipped <= m.Checks && m.SkippedUnknown <= m.Skipped
}

func validPeriod(w totals.Window) bool {
	if !validDay(w.From) || !validDay(w.To) || w.From > w.To || !whole(w.Jobs, w.JobsSkipping) || w.JobsSkipping > w.Jobs || !validMetrics(w.Metrics) || !validMetrics(w.Developer) || (w.Projects != nil && !whole(*w.Projects)) {
		return false
	}
	if t := w.Timed; t != nil {
		if !whole(t.Jobs, t.Checks, t.SavedMS, t.OverheadMS, t.BaselineMS) || !signed(t.NetSavedMS) || t.NetSavedMS != t.SavedMS-t.OverheadMS || t.SavedMS > t.BaselineMS || t.Jobs > w.Jobs || t.Checks > w.Checks || t.SavedMS > w.SavedMS || t.OverheadMS > w.OverheadMS || (t.Jobs > 0 && t.Jobs > t.Checks) || (t.Jobs == 0 && (t.Checks != 0 || t.SavedMS != 0 || t.OverheadMS != 0 || t.BaselineMS != 0)) {
			return false
		}
	}
	if k := w.Work; k != nil {
		t := w.Timed
		if t == nil || !whole(k.Jobs, k.BaselineMS, k.WorkMS) || k.Jobs > t.Jobs || k.BaselineMS > t.BaselineMS || k.WorkMS > k.BaselineMS || (k.Jobs == 0 && (k.BaselineMS != 0 || k.WorkMS != 0)) {
			return false
		}
	}
	return true
}

func validTotals(v *totals.Response) bool {
	_, err := time.Parse(time.RFC3339, v.AsOf)
	return v.V == 1 && err == nil && v.Last30.Projects != nil && validPeriod(v.Last30) && validPeriod(v.Since.Window) && validDay(v.Since.CompleteFrom) && whole(v.Since.UnverifiedDays, v.Since.PendingDays)
}
