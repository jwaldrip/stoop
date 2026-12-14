package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func actionsToken(client *http.Client) tokenSource {
	return func(ctx context.Context, audience string) (string, error) {
		endpoint, err := url.Parse(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
		host := ""
		if endpoint != nil {
			host = endpoint.Hostname()
		}
		if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Fragment != "" || !strings.HasSuffix(host, ".actions.githubusercontent.com") {
			return "", errors.New("invalid token endpoint")
		}
		credential := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if credential == "" {
			return "", errors.New("missing token credential")
		}
		query := endpoint.Query()
		query.Set("audience", audience)
		endpoint.RawQuery = query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return "", errors.New("token request failed")
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		resp, err := client.Do(req)
		if err != nil {
			return "", errors.New("token request failed")
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
		if err != nil || len(body) > 16384 || resp.StatusCode != http.StatusOK {
			return "", errors.New("token request failed")
		}
		var result struct {
			Value string `json:"value"`
		}
		if json.Unmarshal(body, &result) != nil || len(result.Value) == 0 || len(result.Value) > 8192 {
			return "", errors.New("invalid token response")
		}
		return result.Value, nil
	}
}

func main() {
	origin := flag.String("origin", "", "collector origin")
	audience := flag.String("claim-audience", "", "claim token audience")
	accepted := flag.String("reports-accepted", "", "true or false")
	readsAccepted := flag.String("reads-accepted", "", "true or false")
	badgeReadsAccepted := flag.String("badge-reads-accepted", "", "true or false")
	reportAudience := flag.String("report-audience", "", "report token audience")
	reportToken := flag.Bool("report-token", false, "exercise rejected reports with a GitHub token")
	authRoutesAccepted := flag.String("auth-routes-accepted", "", "true or false")
	claimRouteAccepted := flag.String("claim-route-accepted", "", "true or false")
	claim := flag.Bool("claim", false, "exercise a read-only claim")
	flag.Parse()
	base, err := parseOrigin(*origin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "proof:", err)
		os.Exit(2)
	}
	if *accepted != "true" && *accepted != "false" {
		fmt.Fprintln(os.Stderr, "proof: reports-accepted must be true or false")
		os.Exit(2)
	}
	if *readsAccepted != "true" && *readsAccepted != "false" {
		fmt.Fprintln(os.Stderr, "proof: reads-accepted must be true or false")
		os.Exit(2)
	}
	if *badgeReadsAccepted != "true" && *badgeReadsAccepted != "false" {
		fmt.Fprintln(os.Stderr, "proof: badge-reads-accepted must be true or false")
		os.Exit(2)
	}
	if *reportToken && *reportAudience != base.String()+"/v1/reports" {
		fmt.Fprintln(os.Stderr, "proof: report audience must equal origin plus /v1/reports")
		os.Exit(2)
	}
	if *authRoutesAccepted != "true" && *authRoutesAccepted != "false" {
		fmt.Fprintln(os.Stderr, "proof: auth-routes-accepted must be true or false")
		os.Exit(2)
	}
	if *claimRouteAccepted != "true" && *claimRouteAccepted != "false" {
		fmt.Fprintln(os.Stderr, "proof: claim-route-accepted must be true or false")
		os.Exit(2)
	}
	if *claim && (*audience == "" || *audience != base.String()) {
		fmt.Fprintln(os.Stderr, "proof: claim audience must equal origin")
		os.Exit(2)
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p := runner{client: client, origin: base, audience: *audience, reportAudience: *reportAudience, reportToken: *reportToken, accepted: *accepted == "true", readsAccepted: *readsAccepted == "true", badgeReadsAccepted: *badgeReadsAccepted == "true", authRoutesAccepted: *authRoutesAccepted == "true", claimRouteAccepted: *claimRouteAccepted == "true", token: actionsToken(client), out: os.Stdout}
	if err := p.run(context.Background(), *claim); err != nil {
		fmt.Fprintln(os.Stderr, "proof:", err)
		os.Exit(1)
	}
}
