package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type (
	tokenSource func(context.Context, string) (string, error)
	runner      struct {
		client             *http.Client
		origin             *url.URL
		audience           string
		reportAudience     string
		reportToken        bool
		canonical          bool
		accepted           bool
		readsAccepted      bool
		badgeReadsAccepted bool
		authRoutesAccepted bool
		claimRouteAccepted bool
		token              tokenSource
		out                io.Writer
	}
)

type badgeDocument struct {
	V      int           `json:"v"`
	AsOf   string        `json:"as_of"`
	Last30 totals.Window `json:"last_30_days"`
}

func parseOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid origin")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("origin must use HTTPS or loopback HTTP")
		}
	}
	return u, nil
}

func (p runner) request(ctx context.Context, method, path, contentType, token string, body []byte, extraHeaders ...http.Header) (int, http.Header, []byte, error) {
	target := *p.origin
	target.Path = path
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errors.New("request setup failed")
	}
	if method == http.MethodGet && !p.canonical {
		// Firebase Hosting includes __session in the CDN cache key.
		nonce, err := randomBadge()
		if err != nil {
			return 0, nil, nil, err
		}
		req.AddCookie(&http.Cookie{Name: "__session", Value: nonce})
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, headers := range extraHeaders {
		for name, values := range headers {
			for _, value := range values {
				req.Header.Add(name, value)
			}
		}
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, nil, errors.New("request failed")
	}
	defer resp.Body.Close()
	result, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(result) > 65536 {
		return 0, nil, nil, errors.New("invalid response size")
	}
	return resp.StatusCode, resp.Header, result, nil
}

// foreignReportTokens rewrites the claims of a genuine report token so that it names a foreign
// repository, branch or workflow, and keeps the original signature. The signature then covers
// different claims, so the collector must refuse each token as unauthenticated. This checks that
// asserted claims are never trusted without a valid signature; it does not test admission policy.
func foreignReportTokens(parts []string) ([]struct{ label, token string }, error) {
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid report token")
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil || len(claims) == 0 {
		return nil, errors.New("invalid report token")
	}
	var result []struct{ label, token string }
	for _, foreign := range []struct {
		label string
		edit  map[string]any
	}{
		{"foreign repository report", map[string]any{"repository": "example/foreign", "repository_id": "1", "repository_owner_id": "2"}},
		{"foreign branch report", map[string]any{"ref": "refs/heads/feature", "event_name": "pull_request"}},
		{"foreign workflow report", map[string]any{
			"workflow_ref":     "example/foreign/.github/workflows/x.yml@refs/heads/main",
			"job_workflow_ref": "example/foreign/.github/workflows/y.yml@refs/heads/main",
		}},
	} {
		edited := make(map[string]any, len(claims)+len(foreign.edit))
		for name, value := range claims {
			edited[name] = value
		}
		for name, value := range foreign.edit {
			edited[name] = value
		}
		body, err := json.Marshal(edited)
		if err != nil {
			return nil, errors.New("invalid report token")
		}
		result = append(result, struct{ label, token string }{
			foreign.label, parts[0] + "." + base64.RawURLEncoding.EncodeToString(body) + "." + parts[2],
		})
	}
	return result, nil
}

func randomBadge() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("random source unavailable")
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])), nil
}

func validBadgeID(value string) bool {
	if len(value) != 26 {
		return false
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func validMetrics(m totals.Metrics) bool {
	const max = int64(9_007_199_254_740_991)
	values := []int64{m.Checks, m.Skipped, m.SkippedUnknown, m.SavedMS, m.OverheadMS, m.LargestSavedMS, m.LongestUnchangedS, m.InputsChecked}
	for _, value := range values {
		if value < 0 || value > max {
			return false
		}
	}
	return m.SkippedUnknown <= m.Skipped && m.Skipped <= m.Checks && m.LargestSavedMS <= m.SavedMS && m.NetSavedMS >= -max && m.NetSavedMS <= max
}

func (doc *badgeDocument) decodeChecked(body []byte, empty bool) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(doc) != nil {
		return errors.New("invalid badge JSON")
	}
	encoded, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(encoded, body) || doc.V != 1 || doc.Last30.Projects != nil || doc.Last30.Timed != nil {
		return errors.New("invalid badge shape")
	}
	asof, err := time.Parse(time.RFC3339, doc.AsOf)
	if err != nil {
		return errors.New("invalid badge timestamp")
	}
	to := asof.UTC().Format("2006-01-02")
	from := asof.UTC().AddDate(0, 0, -29).Format("2006-01-02")
	if doc.Last30.To != to || doc.Last30.From != from {
		return errors.New("invalid badge window")
	}
	if doc.Last30.Jobs < 0 || doc.Last30.Jobs > 9_007_199_254_740_991 || doc.Last30.JobsSkipping < 0 || doc.Last30.JobsSkipping > doc.Last30.Jobs || !validMetrics(doc.Last30.Metrics) || !validMetrics(doc.Last30.Developer) {
		return errors.New("invalid badge totals")
	}
	if empty && (doc.Last30.Jobs != 0 || doc.Last30.JobsSkipping != 0 || doc.Last30.Metrics != (totals.Metrics{}) || doc.Last30.Developer != (totals.Metrics{})) {
		return errors.New("unexpected badge data")
	}
	return nil
}

func (p runner) readTotals(ctx context.Context) (time.Time, error) {
	start := time.Now()
	body, err := p.check(ctx, "totals", http.MethodGet, "/v1/totals", "", "", nil, 200, "no-store", "application/json")
	end := time.Now()
	if err != nil {
		return time.Time{}, err
	}
	var doc totals.Response
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil {
		return time.Time{}, errors.New("invalid totals JSON")
	}
	canonical, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(canonical, body) || doc.V != 1 {
		return time.Time{}, errors.New("invalid totals shape")
	}
	for _, w := range []totals.Window{doc.Last30, doc.Since.Window} {
		t := w.Timed
		if t == nil || t.Jobs < 0 || t.Jobs > w.Jobs || t.Checks < t.Jobs || t.Checks > w.Checks ||
			t.SavedMS < 0 || t.SavedMS > w.SavedMS || t.OverheadMS < 0 || t.OverheadMS > w.OverheadMS ||
			t.SavedMS > 9_007_199_254_740_991 || t.OverheadMS > 9_007_199_254_740_991 ||
			t.BaselineMS < t.SavedMS || t.BaselineMS > 9_007_199_254_740_991 || t.NetSavedMS != t.SavedMS-t.OverheadMS ||
			(t.Jobs == 0 && *t != (totals.Timed{})) {
			return time.Time{}, errors.New("invalid timed totals")
		}
	}
	return checkedFreshTime(doc.AsOf, start, end)
}

// Timestamps have second precision. Permit one minute of clock skew in either
// direction, but require each response to have been generated for this request.
func checkedFreshTime(value string, start, end time.Time) (time.Time, error) {
	asof, err := time.Parse(time.RFC3339, value)
	if err != nil || asof.Before(start.Add(-time.Minute)) || asof.After(end.Add(time.Minute)) {
		return time.Time{}, errors.New("stale response timestamp")
	}
	return asof, nil
}

// Badge snapshots can be cached at the collector for up to one minute, in
// addition to the same one-minute clock skew allowed for totals.
func checkedBadgeTime(value string, start, end time.Time) (time.Time, error) {
	asof, err := time.Parse(time.RFC3339, value)
	if err != nil || asof.Before(start.Add(-2*time.Minute)) || asof.After(end.Add(time.Minute)) {
		return time.Time{}, errors.New("stale response timestamp")
	}
	return asof, nil
}

// Wait more than the timestamp precision, independent of clock alignment.
func waitTimestampTick(ctx context.Context) error {
	timer := time.NewTimer(1100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p runner) check(ctx context.Context, label, method, path, contentType, token string, body []byte, want int, cache, media string, extraHeaders ...http.Header) ([]byte, error) {
	status, headers, response, err := p.request(ctx, method, path, contentType, token, body, extraHeaders...)
	if err != nil || status != want {
		return nil, fmt.Errorf("%s: unexpected response", label)
	}
	if path == "/v1/totals" && headers.Get("Access-Control-Allow-Origin") != "*" {
		return nil, errors.New("totals: invalid CORS headers")
	}
	if headers.Get("X-Content-Type-Options") != "nosniff" || headers.Get("Cache-Control") != cache {
		return nil, fmt.Errorf("%s: invalid headers", label)
	}
	if media != "" {
		actual, _, e := mime.ParseMediaType(headers.Get("Content-Type"))
		if e != nil || actual != media {
			return nil, fmt.Errorf("%s: invalid content type", label)
		}
	}
	if media == "image/svg+xml" && headers.Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; sandbox" {
		return nil, fmt.Errorf("%s: invalid content security policy", label)
	}
	if want != http.StatusOK && len(response) != 0 {
		return nil, fmt.Errorf("%s: unexpected error body", label)
	}
	return response, nil
}

func (p runner) run(ctx context.Context, claim bool) error {
	id, err := randomBadge()
	if err != nil {
		return err
	}
	if p.badgeReadsAccepted {
		svg, err := p.check(ctx, "empty badge SVG", http.MethodGet, "/b/"+id+".svg", "", "", nil, 200, "no-store", "image/svg+xml")
		if err != nil {
			return err
		}
		expected, err := badge.SVG("ci", nil)
		if err != nil || !bytes.Equal(svg, expected) {
			return errors.New("empty badge SVG: unexpected content")
		}
		start := time.Now()
		result, err := p.check(ctx, "empty badge JSON", http.MethodGet, "/b/"+id+".json", "", "", nil, 200, "no-store", "application/json")
		end := time.Now()
		if err != nil {
			return err
		}
		var doc badgeDocument
		if err = doc.decodeChecked(result, true); err != nil {
			return err
		}
		if _, err = checkedBadgeTime(doc.AsOf, start, end); err != nil {
			return fmt.Errorf("empty badge JSON: %w", err)
		}
	} else {
		for _, ext := range []string{"svg", "json"} {
			if _, err := p.check(ctx, "disabled badge "+ext, http.MethodGet, "/b/"+id+"."+ext, "", "", nil, 410, "no-store", ""); err != nil {
				return err
			}
		}
	}
	for _, x := range []struct{ label, path string }{{"invalid badge", "/b/A" + id[1:] + ".svg"}, {"unknown route", "/v1/not-a-route"}} {
		if _, err = p.check(ctx, x.label, http.MethodGet, x.path, "", "", nil, 404, "no-store", ""); err != nil {
			return err
		}
	}
	// The public run checks the ordinary cookie-free URL after the origin
	// diagnostic. The other origins and disabled routes keep the fresh key.
	visitor := p
	visitor.canonical = claim
	if p.readsAccepted {
		first, err := p.readTotals(ctx)
		if err != nil {
			return fmt.Errorf("totals: %w", err)
		}
		if err := waitTimestampTick(ctx); err != nil {
			return err
		}
		next, err := visitor.readTotals(ctx)
		if err != nil {
			return fmt.Errorf("totals: %w", err)
		}
		if !next.After(first) {
			return errors.New("totals: timestamp did not advance")
		}
	} else if _, err := p.check(ctx, "totals", http.MethodGet, "/v1/totals", "", "", nil, 410, "no-store", ""); err != nil {
		return err
	}
	status, headers, body, err := p.request(ctx, http.MethodGet, "/v1/reports", "", "", nil)
	if err != nil || status != 405 || headers.Get("Allow") != "POST" || headers.Get("Cache-Control") != "no-store" || headers.Get("X-Content-Type-Options") != "nosniff" || len(body) != 0 {
		return errors.New("report method: unexpected response")
	}
	if _, err = p.check(ctx, "missing report token", http.MethodPost, "/v1/reports", "application/json", "", []byte("{}"), 410, "no-store", ""); err != nil {
		return err
	}
	forgedStatus := http.StatusGone
	if p.accepted {
		forgedStatus = http.StatusUnauthorized
	}
	if _, err = p.check(ctx, "forged report token", http.MethodPost, "/v1/reports", "application/json", "not-a-token", []byte("{}"), forgedStatus, "no-store", ""); err != nil {
		return err
	}
	if p.reportToken && p.accepted {
		if p.token == nil {
			return errors.New("report token source unavailable")
		}
		token, err := p.token(ctx, p.reportAudience)
		if err != nil {
			return errors.New("report token unavailable")
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			return errors.New("invalid report token")
		}
		for _, part := range parts {
			if part == "" || strings.IndexFunc(part, func(c rune) bool {
				return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_')
			}) >= 0 {
				return errors.New("invalid report token")
			}
		}
		replacement := byte('A')
		if parts[2][0] == replacement {
			replacement = 'B'
		}
		badSignature := parts[0] + "." + parts[1] + "." + string(replacement) + parts[2][1:]
		wrongAudience, err := p.token(ctx, "stoop-metrics-proof-negative")
		if err != nil {
			return errors.New("negative report token unavailable")
		}
		invalidBody := []byte("{}")
		if _, decodeErr := schema.Decode(invalidBody); decodeErr == nil {
			return errors.New("unsafe proof body")
		}
		negatives := []struct{ label, token string }{
			{"report audience", wrongAudience},
			{"report signature", badSignature},
		}
		foreign, err := foreignReportTokens(parts)
		if err != nil {
			return err
		}
		negatives = append(negatives, foreign...)
		for _, negative := range negatives {
			if _, err = p.check(ctx, negative.label, http.MethodPost, "/v1/reports", "application/json", negative.token, invalidBody, http.StatusUnauthorized, "no-store", ""); err != nil {
				return err
			}
		}
		if _, err = p.check(ctx, "unauthorized delegation", http.MethodPost, "/v1/reports", "application/json", token, invalidBody, http.StatusForbidden, "no-store", "", http.Header{"X-Stoop-Source-Check-Run-Id": []string{"1"}}); err != nil {
			return err
		}
		fmt.Fprintln(p.out, "ok unauthorized delegation returns 403")
		for _, x := range []struct {
			label, media string
			body         []byte
			status       int
		}{{"report media", "text/plain", []byte("{}"), 415}, {"report size", "application/json", bytes.Repeat([]byte{'x'}, schema.MaxBytes+1), 413}, {"invalid report", "application/json", []byte("{}"), 400}} {
			if _, decodeErr := schema.Decode(x.body); decodeErr == nil {
				return errors.New("unsafe proof body")
			}
			if _, err = p.check(ctx, x.label, http.MethodPost, "/v1/reports", x.media, token, x.body, x.status, "no-store", ""); err != nil {
				return err
			}
		}
	}
	for _, route := range []struct {
		path    string
		enabled bool
	}{{"/v1/claim", p.claimRouteAccepted}, {"/v1/delete", p.authRoutesAccepted}} {
		path := route.path
		if route.enabled {
			for _, token := range []string{"", "not-a-token"} {
				if _, err = p.check(ctx, path+" authorization", http.MethodPost, path, "", token, nil, 401, "no-store", ""); err != nil {
					return err
				}
			}
		} else {
			for _, x := range []struct {
				label, method, contentType, token string
				body                              []byte
			}{
				{"GET", http.MethodGet, "", "", nil},
				{"missing token", http.MethodPost, "application/json", "", []byte("{}")},
				{"malformed token", http.MethodPost, "application/json", "not-a-token", []byte("{}")},
				{"valid-looking token", http.MethodPost, "application/json", "e30.e30.AA", []byte("{}")},
			} {
				label := "disabled " + path + " " + x.label
				status, headers, response, err := p.request(ctx, x.method, path, x.contentType, x.token, x.body)
				if err != nil || status != http.StatusGone {
					return fmt.Errorf("%s: unexpected response", label)
				}
				if headers.Get("Cache-Control") != "no-store" || headers.Get("X-Content-Type-Options") != "nosniff" {
					return fmt.Errorf("%s: invalid headers", label)
				}
				if _, ok := headers["Allow"]; ok {
					return fmt.Errorf("%s: unexpected Allow header", label)
				}
				if len(response) != 0 {
					return fmt.Errorf("%s: unexpected error body", label)
				}
			}
		}
	}
	fmt.Fprintln(p.out, "ok safe endpoint checks")
	if !claim {
		return nil
	}
	if !p.claimRouteAccepted {
		fmt.Fprintln(p.out, "ok claim checks skipped: claim route disabled")
		return nil
	}
	if p.token == nil {
		return errors.New("claim token source unavailable")
	}
	token, err := p.token(ctx, p.audience)
	if err != nil {
		return errors.New("claim token unavailable")
	}
	var previous string
	for range 2 {
		body, err := p.check(ctx, "claim", http.MethodPost, "/v1/claim", "", token, nil, 200, "no-store", "application/json")
		if err != nil {
			return err
		}
		var result struct {
			Badge string `json:"badge"`
		}
		if json.Unmarshal(body, &result) != nil || !validBadgeID(result.Badge) {
			return errors.New("claim: invalid response")
		}
		canonical, _ := json.Marshal(result)
		if !bytes.Equal(canonical, body) || (previous != "" && previous != result.Badge) {
			return errors.New("claim: inconsistent response")
		}
		previous = result.Badge
	}
	negative, err := p.token(ctx, "stoop-metrics-proof-negative")
	if err != nil {
		return errors.New("negative token unavailable")
	}
	if _, err = p.check(ctx, "claim audience", http.MethodPost, "/v1/claim", "", negative, nil, 401, "no-store", ""); err != nil {
		return err
	}
	if p.badgeReadsAccepted {
		var claimed badgeDocument
		var firstWindow totals.Window
		var svg []byte
		for i, reader := range []runner{p, visitor} {
			if i > 0 {
				svg, err = visitor.check(ctx, "claimed badge SVG", http.MethodGet, "/b/"+previous+".svg", "", "", nil, 200, "no-store", "image/svg+xml")
				if err != nil {
					return err
				}
			}
			start := time.Now()
			data, err := reader.check(ctx, "claimed badge", http.MethodGet, "/b/"+previous+".json", "", "", nil, 200, "no-store", "application/json")
			end := time.Now()
			if err != nil {
				return err
			}
			if err := claimed.decodeChecked(data, false); err != nil {
				return err
			}
			if _, err := checkedBadgeTime(claimed.AsOf, start, end); err != nil {
				return fmt.Errorf("claimed badge: %w", err)
			}
			if i == 0 {
				firstWindow = claimed.Last30
			}
		}
		// Reports can arrive between reads. Compare exact SVG bytes only if
		// the JSON windows bracketing the image agree.
		if firstWindow == claimed.Last30 {
			var net *int64
			if claimed.Last30.Jobs > 0 {
				net = &claimed.Last30.NetSavedMS
			}
			expected, err := badge.SVG("ci", net)
			if err != nil || !bytes.Equal(svg, expected) {
				return errors.New("claimed badge SVG: unexpected content")
			}
		}
		// A newly admitted project may have no reports yet. Separate reachability
		// from evidence of intake without disclosing its handle or counts.
		if claimed.Last30.Jobs > 0 && claimed.Last30.Checks > 0 {
			fmt.Fprintln(p.out, "ok claimed badge includes CI reports")
		} else {
			fmt.Fprintln(p.out, "claimed badge empty: CI intake unverified")
		}
	} else {
		fmt.Fprintln(p.out, "ok claimed badge read skipped: reads disabled")
	}
	fmt.Fprintln(p.out, "ok claim checks")
	return nil
}
