package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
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

type tokenSource func(context.Context, string) (string, error)
type runner struct {
	client             *http.Client
	origin             *url.URL
	audience           string
	accepted           bool
	readsAccepted      bool
	authRoutesAccepted bool
	token              tokenSource
	out                io.Writer
}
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
func (p runner) request(ctx context.Context, method, path, contentType, token string, body []byte) (int, http.Header, []byte, error) {
	target := *p.origin
	target.Path = path
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errors.New("request setup failed")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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
func checkedBadgeJSON(body []byte, empty bool) error {
	var doc badgeDocument
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil {
		return errors.New("invalid badge JSON")
	}
	encoded, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(encoded, body) || doc.V != 1 || doc.Last30.Projects != nil {
		return errors.New("invalid badge shape")
	}
	asof, err := time.Parse(time.RFC3339, doc.AsOf)
	if err != nil {
		return errors.New("invalid badge timestamp")
	}
	// A process cache hit can be cached again by Hosting.
	age := time.Since(asof)
	if age < -2*time.Minute || age > 22*time.Minute {
		return errors.New("stale badge timestamp")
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
func (p runner) check(ctx context.Context, label, method, path, contentType, token string, body []byte, want int, cache, media string) ([]byte, error) {
	status, headers, response, err := p.request(ctx, method, path, contentType, token, body)
	if err != nil || status != want {
		return nil, fmt.Errorf("%s: unexpected response", label)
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
	if p.readsAccepted {
		svg, err := p.check(ctx, "empty badge SVG", http.MethodGet, "/b/"+id+".svg", "", "", nil, 200, "public, max-age=3600", "image/svg+xml")
		if err != nil {
			return err
		}
		expected, err := badge.SVG("ci", nil)
		if err != nil || !bytes.Equal(svg, expected) {
			return errors.New("empty badge SVG: unexpected content")
		}
		result, err := p.check(ctx, "empty badge JSON", http.MethodGet, "/b/"+id+".json", "", "", nil, 200, "public, max-age=600", "application/json")
		if err != nil {
			return err
		}
		if err = checkedBadgeJSON(result, true); err != nil {
			return err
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
	status, headers, body, err := p.request(ctx, http.MethodGet, "/v1/reports", "", "", nil)
	if err != nil || status != 405 || headers.Get("Allow") != "POST" || headers.Get("Cache-Control") != "no-store" || headers.Get("X-Content-Type-Options") != "nosniff" || len(body) != 0 {
		return errors.New("report method: unexpected response")
	}
	for _, x := range []struct {
		label, media   string
		body           []byte
		acceptedStatus int
	}{{"report media", "text/plain", []byte("{}"), 415}, {"report size", "application/json", bytes.Repeat([]byte{'x'}, schema.MaxBytes+1), 413}, {"invalid report", "application/json", []byte("{}"), 400}} {
		if _, decodeErr := schema.Decode(x.body); decodeErr == nil {
			return errors.New("unsafe proof body")
		}
		want := x.acceptedStatus
		if !p.accepted {
			want = 410
		}
		if _, err = p.check(ctx, x.label, http.MethodPost, "/v1/reports", x.media, "", x.body, want, "no-store", ""); err != nil {
			return err
		}
	}
	if p.authRoutesAccepted {
		for _, x := range []struct{ label, path, token string }{{"claim authorization", "/v1/claim", ""}, {"delete authorization", "/v1/delete", ""}, {"invalid delete token", "/v1/delete", "not-a-token"}} {
			if _, err = p.check(ctx, x.label, http.MethodPost, x.path, "", x.token, nil, 401, "no-store", ""); err != nil {
				return err
			}
		}
	} else {
		for _, path := range []string{"/v1/claim", "/v1/delete"} {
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
	if !p.authRoutesAccepted {
		fmt.Fprintln(p.out, "ok claim checks skipped: auth routes disabled")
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
	if p.readsAccepted {
		body, err = p.check(ctx, "claimed badge", http.MethodGet, "/b/"+previous+".json", "", "", nil, 200, "public, max-age=600", "application/json")
		if err != nil {
			return err
		}
		if err = checkedBadgeJSON(body, false); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(p.out, "ok claimed badge read skipped: reads disabled and CDN cache may persist")
	}
	fmt.Fprintln(p.out, "ok claim checks")
	return nil
}
