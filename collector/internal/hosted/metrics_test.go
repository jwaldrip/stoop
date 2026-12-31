package hosted

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type notifiedContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *notifiedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

type metricsTransport func(*http.Request) (*http.Response, error)

func (f metricsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func metricsResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Cache-Control": {"no-store"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func testMetrics(f metricsTransport) *metricsReader {
	return &metricsReader{
		client:   &http.Client{Transport: f, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		reported: func(context.Context) (map[int64]TallyDay, error) { return nil, nil },
		now:      func() time.Time { return time.Date(2026, 1, 30, 0, 0, 0, 0, time.UTC) },
	}
}

func TestRepositoryBadgeWireAndValidation(t *testing.T) {
	var calls int
	m := testMetrics(func(r *http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			if r.URL.Scheme != "http" || r.URL.Host != "metadata.google.internal" || r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/identity" || r.URL.Query().Get("audience") != badgeURL || r.URL.Query().Get("format") != "full" || r.Header.Get("Metadata-Flavor") != "Google" {
				t.Errorf("bad metadata request: %s", r.URL)
			}
			return metricsResponse(200, "service-token"), nil
		case 2:
			b, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || r.URL.String() != badgeURL || string(b) != `{"repository_id":"42"}` || r.Header.Get("X-Stoop-Service-Token") != "service-token" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
				t.Errorf("bad badge request: %s %s", r.URL, b)
			}
			return metricsResponse(200, `{"badge_snapshot":{"as_of":123,"jobs":9,"net_saved_ms":-100}}`), nil
		default:
			t.Error("unexpected request")
			return nil, errors.New("unexpected")
		}
	})
	got := m.repositoryBadge(context.Background(), "42")
	if !got.ok || got.snapshot == nil || *got.snapshot != (BadgeSnapshot{AsOf: 123, Jobs: 9, NetSavedMS: -100}) || calls != 2 {
		t.Fatalf("got %+v, calls %d", got, calls)
	}
	if m.repositoryBadge(context.Background(), "042").ok || calls != 2 {
		t.Fatal("invalid id was sent")
	}
}

func TestRepositoryBadgeFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"empty", 204, "", true},
		{"disabled", 410, "", false},
		{"old service", 404, "", false},
		{"missing field", 200, `{"badge_snapshot":{"as_of":1,"jobs":2}}`, false},
		{"duplicate", 200, `{"badge_snapshot":{"as_of":1,"jobs":2,"jobs":3,"net_saved_ms":1}}`, false},
		{"zero jobs", 200, `{"badge_snapshot":{"as_of":1,"jobs":0,"net_saved_ms":1}}`, false},
		{"date past year 9999", 200, `{"badge_snapshot":{"as_of":253402300800,"jobs":2,"net_saved_ms":1}}`, false},
		{"extra field", 200, `{"badge_snapshot":{"as_of":1,"jobs":2,"net_saved_ms":1,"other":1}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testMetrics(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "metadata.google.internal" {
					return metricsResponse(200, "token"), nil
				}
				return metricsResponse(tc.status, tc.body), nil
			})
			got := m.repositoryBadge(context.Background(), "42")
			if got.ok != tc.ok || (tc.ok && got.snapshot != nil) {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestReportBadgeReadFollowsAuthorization(t *testing.T) {
	h, store, gh, _ := fixture(t)
	var calls atomic.Int32
	h.metrics = testMetrics(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Host == "metadata.google.internal" {
			return metricsResponse(200, "token"), nil
		}
		b, _ := io.ReadAll(r.Body)
		if string(b) != `{"repository_id":"1"}` {
			t.Errorf("wrong repo id: %s", b)
		}
		return metricsResponse(200, `{"badge_snapshot":{"as_of":123,"jobs":9,"net_saved_ms":999}}`), nil
	})
	store.repo.Mode, store.repo.Visibility = "private", "private"
	store.rec.Mode = "private"
	gh.repo.Visibility = "private"
	if w := request(h, "GET", "/example/project", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "/auth/login?return=") || calls.Load() != 0 {
		t.Fatalf("anonymous: %d, calls %d", w.Code, calls.Load())
	}
	value, err := h.Sessions.seal(sessionData{Kind: "session", UserID: 5, Token: "user-token", Expiry: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "__session", Value: value}
	gh.errorActions = errDenied
	request(h, "GET", "/example/project", nil, cookie)
	if calls.Load() != 0 {
		t.Fatal("badge fetched without Actions access")
	}
	gh.errorActions = nil
	w := request(h, "GET", "/example/project", nil, cookie)
	if w.Code != 200 || calls.Load() != 2 || !strings.Contains(w.Body.String(), `"badge_live":true`) || !strings.Contains(w.Body.String(), `"net_saved_ms":999`) {
		t.Fatalf("authorized report: %d calls %d", w.Code, calls.Load())
	}
	request(h, "GET", "/example/project/data.json?view=report", nil, cookie)
	if calls.Load() != 2 {
		t.Fatal("data.json fetched badge")
	}
}

func TestReportBadgeFallbackDoesNotBlock(t *testing.T) {
	h, store, _, _ := fixture(t)
	// Only version 2 publishers can include a snapshot.
	rec, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	rec.Run, rec.Mode = store.rec.Run, store.rec.Mode
	rec.BadgeSnapshot = &BadgeSnapshot{AsOf: 123, Jobs: 4, NetSavedMS: 55}
	store.rec = rec
	h.metrics = testMetrics(func(r *http.Request) (*http.Response, error) { return nil, errors.New("unavailable") })
	w := request(h, "GET", "/example/project", nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"badge_live":false`) || !strings.Contains(w.Body.String(), `"net_saved_ms":55`) {
		t.Fatalf("fallback report: %d", w.Code)
	}
}

func TestReportBadgeEmptyAndTransientHistory(t *testing.T) {
	h, _, gh, _ := fixture(t)
	var calls atomic.Int32
	h.metrics = testMetrics(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Host == "metadata.google.internal" {
			return metricsResponse(200, "token"), nil
		}
		return metricsResponse(204, ""), nil
	})
	w := request(h, "GET", "/example/project", nil, nil)
	if w.Code != 200 || calls.Load() != 2 || !strings.Contains(w.Body.String(), `"badge_live":true`) || !strings.Contains(w.Body.String(), `"badge_snapshot":null`) {
		t.Fatalf("no jobs: %d, calls %d", w.Code, calls.Load())
	}
	gh.errorActions = errGitHubTransient
	w = request(h, "GET", "/example/project", nil, nil)
	if w.Code != 200 || calls.Load() != 2 || !strings.Contains(w.Body.String(), `"badge_live":false`) {
		t.Fatalf("transient Actions: %d, calls %d", w.Code, calls.Load())
	}
	h.ViewsAccepted = false
	request(h, "GET", "/example/project", nil, nil)
	if calls.Load() != 2 {
		t.Fatal("disabled views fetched badge")
	}
}

func TestMetricsRequestTimeout(t *testing.T) {
	m := testMetrics(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := m.repositoryBadge(ctx, "42"); got.ok {
		t.Fatal("cancelled badge request succeeded")
	}
	if got := m.publicTotals(ctx); got != nil {
		t.Fatal("cancelled totals request succeeded")
	}
}

func TestPublicTotalsSharedReadSurvivesCallerCancellation(t *testing.T) {
	projects := int64(1)
	window := totals.Window{From: "2026-01-01", To: "2026-01-30", Projects: &projects}
	value := totals.Response{V: 1, AsOf: "2026-01-30T00:00:00Z", Last30: window, Since: totals.SinceWindow{Window: window, Complete: true, CompleteFrom: "2026-01-01"}}
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	m := testMetrics(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(started)
		select {
		case <-release:
			return metricsResponse(200, string(body)), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan *totals.Response, 1)
	go func() { first <- m.publicTotals(ctx) }()
	<-started
	second := make(chan *totals.Response, 1)
	waiter := &notifiedContext{Context: context.Background(), waiting: make(chan struct{})}
	go func() { second <- m.publicTotals(waiter) }()
	<-waiter.waiting
	cancel()
	if <-first != nil {
		t.Fatal("canceled caller got a response")
	}
	close(release)
	if <-second == nil || calls.Load() != 1 {
		t.Fatalf("shared read failed, calls=%d", calls.Load())
	}
}

func TestPublicTotalsFailureBackoffAndRecovery(t *testing.T) {
	projects := int64(1)
	window := totals.Window{From: "2026-01-01", To: "2026-01-30", Projects: &projects}
	value := totals.Response{V: 1, AsOf: "2026-01-30T00:00:00Z", Last30: window, Since: totals.SinceWindow{Window: window, Complete: true, CompleteFrom: "2026-01-01"}}
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	m := testMetrics(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return metricsResponse(503, ""), nil
		}
		return metricsResponse(200, string(body)), nil
	})
	m.cached = &value
	m.cachedUntil = m.now().Add(-time.Second)
	if m.publicTotals(context.Background()) != nil || m.publicTotals(context.Background()) != nil || calls.Load() != 1 {
		t.Fatalf("failed totals returned stale data or retried: calls=%d", calls.Load())
	}
	m.mu.Lock()
	m.retryAfter = time.Time{}
	m.mu.Unlock()
	if m.publicTotals(context.Background()) == nil || calls.Load() != 2 {
		t.Fatalf("retry did not recover: calls=%d", calls.Load())
	}
}

func TestPublicTotalsValidationAndCache(t *testing.T) {
	projects := int64(1)
	window := totals.Window{From: "2026-01-01", To: "2026-01-30", Projects: &projects}
	v := totals.Response{V: 1, AsOf: "2026-01-30T00:00:00Z", Last30: window, Since: totals.SinceWindow{Window: window, Complete: true, CompleteFrom: "2026-01-01"}}
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	m := testMetrics(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.String() != totalsURL || r.Header.Get("Authorization") != "" || r.Header.Get("X-Stoop-Service-Token") != "" {
			t.Error("unexpected totals request")
		}
		return metricsResponse(200, string(body)), nil
	})
	if m.publicTotals(context.Background()) == nil || m.publicTotals(context.Background()) == nil || calls != 1 {
		t.Fatalf("valid totals/cache calls=%d", calls)
	}
	m.cachedUntil = time.Time{}
	body = []byte(strings.Replace(string(body), `"jobs":0`, `"jobs":-1`, 1))
	if m.publicTotals(context.Background()) != nil || calls != 2 {
		t.Fatal("invalid stale totals accepted")
	}
	m.cachedUntil = time.Time{}
	body = []byte(`{"v":1}`)
	if m.publicTotals(context.Background()) != nil {
		t.Fatal("incomplete totals accepted")
	}
}
