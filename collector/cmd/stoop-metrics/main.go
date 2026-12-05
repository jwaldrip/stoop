package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/httpapi"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/ingest"
	"github.com/jwaldrip/stoop/collector/internal/limits"
	"github.com/jwaldrip/stoop/collector/internal/logx"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	firestorestore "github.com/jwaldrip/stoop/collector/internal/store/firestore"
	"github.com/jwaldrip/stoop/collector/internal/totals"
)

type config struct {
	key                                                                 []byte
	project, database, origin, port, deleteAudience, reportAudience     string
	reports, developer, reads, badgeReads, authRoutes                   bool
	repositoryID, ownerID, ciWorkflow, collectorWorkflow, proofWorkflow string
}

func readConfig() (config, error) {
	var c config
	if _, exists := os.LookupEnv("FIRESTORE_EMULATOR_HOST"); exists {
		return c, errors.New("emulator configuration is forbidden")
	}
	for _, name := range []string{"PKEY_SECRET", "GOOGLE_CLOUD_PROJECT", "FIRESTORE_DATABASE", "REPORTS_ACCEPTED", "DEVELOPER_REPORTS_ACCEPTED", "READS_ACCEPTED", "BADGE_READS_ACCEPTED", "AUTH_ROUTES_ACCEPTED", "PUBLIC_ORIGIN", "DELETE_AUDIENCE", "REPORT_AUDIENCE", "REPORT_REPOSITORY_IDS", "REPORT_OWNER_ID", "REPORT_CI_WORKFLOW", "REPORT_COLLECTOR_WORKFLOW", "REPORT_PROOF_WORKFLOW", "PORT"} {
		if os.Getenv(name) == "" {
			return c, errors.New("required configuration missing")
		}
	}
	var err error
	c.key, err = base64.StdEncoding.DecodeString(os.Getenv("PKEY_SECRET"))
	if err != nil || len(c.key) != 32 {
		return config{}, errors.New("invalid secret configuration")
	}
	c.project = os.Getenv("GOOGLE_CLOUD_PROJECT")
	c.database = os.Getenv("FIRESTORE_DATABASE")
	c.origin = os.Getenv("PUBLIC_ORIGIN")
	c.deleteAudience = os.Getenv("DELETE_AUDIENCE")
	c.reportAudience = os.Getenv("REPORT_AUDIENCE")
	c.repositoryID = os.Getenv("REPORT_REPOSITORY_IDS")
	c.ownerID = os.Getenv("REPORT_OWNER_ID")
	c.ciWorkflow = os.Getenv("REPORT_CI_WORKFLOW")
	c.collectorWorkflow = os.Getenv("REPORT_COLLECTOR_WORKFLOW")
	c.proofWorkflow = os.Getenv("REPORT_PROOF_WORKFLOW")
	if _, err := identity.RepositoryIDProject(c.repositoryID); err != nil {
		return config{}, errors.New("invalid report repository")
	}
	if _, err := identity.RepositoryIDProject(c.ownerID); err != nil {
		return config{}, errors.New("invalid report owner")
	}
	c.port = os.Getenv("PORT")
	c.reports, err = strconv.ParseBool(os.Getenv("REPORTS_ACCEPTED"))
	if err != nil {
		return config{}, errors.New("invalid report switch")
	}
	c.developer, err = strconv.ParseBool(os.Getenv("DEVELOPER_REPORTS_ACCEPTED"))
	if err != nil {
		return config{}, errors.New("invalid developer switch")
	}
	c.reads, err = strconv.ParseBool(os.Getenv("READS_ACCEPTED"))
	if err != nil {
		return config{}, errors.New("invalid reads switch")
	}
	c.badgeReads, err = strconv.ParseBool(os.Getenv("BADGE_READS_ACCEPTED"))
	if err != nil {
		return config{}, errors.New("invalid badge reads switch")
	}
	c.authRoutes, err = strconv.ParseBool(os.Getenv("AUTH_ROUTES_ACCEPTED"))
	if err != nil {
		return config{}, errors.New("invalid auth route switch")
	}
	origin, err := url.Parse(c.origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return config{}, errors.New("invalid public origin")
	}
	audience, err := url.Parse(c.deleteAudience)
	if err != nil || audience.Scheme != "https" || audience.Host == "" || audience.User != nil || audience.RawQuery != "" || audience.Fragment != "" || c.deleteAudience == c.origin {
		return config{}, errors.New("invalid delete audience")
	}
	reportAudience, err := url.Parse(c.reportAudience)
	if err != nil || reportAudience.Scheme != "https" || reportAudience.Host == "" || reportAudience.User != nil || reportAudience.RawQuery != "" || reportAudience.ForceQuery || reportAudience.Fragment != "" || c.reportAudience == c.origin || c.reportAudience == c.deleteAudience {
		return config{}, errors.New("invalid report audience")
	}
	port, err := strconv.Atoi(c.port)
	if err != nil || port < 1 || port > 65535 {
		return config{}, errors.New("invalid port")
	}
	return c, nil
}

func newServer(addr string, handler http.Handler) *http.Server {
	// Requests rejected by net/http's parser precede the handler and its response headers.
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024, ErrorLog: log.New(io.Discard, "", 0), DisableGeneralOptionsHandler: true}
}

func run() error {
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	client, err := firestore.NewClientWithDatabase(ctx, cfg.project, cfg.database)
	if err != nil {
		return errors.New("cannot initialize store")
	}
	defer client.Close()
	counters := &logx.Counters{}
	db := firestorestore.New(client)
	handler := &httpapi.Handler{Ingest: ingest.New(db, cfg.key, nil), ClaimVerifier: oidc.New(cfg.origin), DeleteVerifier: oidc.New(cfg.deleteAudience), ReportVerifier: oidc.New(cfg.reportAudience), ReportRepositories: map[string]struct{}{cfg.repositoryID: {}}, ReportPolicy: &httpapi.ReportPolicy{OwnerID: cfg.ownerID, CIWorkflow: cfg.ciWorkflow, CollectorWorkflow: cfg.collectorWorkflow, ProofWorkflow: cfg.proofWorkflow}, Store: db, Key: cfg.key, Limits: limits.New(nil), Logs: counters, ReportsAccepted: cfg.reports, DeveloperReportsAccepted: cfg.developer, ReadsAccepted: cfg.reads, BadgeReadsAccepted: cfg.badgeReads, AuthRoutesAccepted: cfg.authRoutes}
	server := newServer(net.JoinHostPort("", cfg.port), handler)
	handler.Reads = totals.New(db, nil)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	go func() {
		for {
			select {
			case <-ticker.C:
				counters.Flush(os.Stderr)
			case <-ctx.Done():
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return errors.New("server shutdown failed")
		}
		return nil
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("server stopped")
		}
		return nil
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "stoop-metrics:", err)
		os.Exit(1)
	}
}
