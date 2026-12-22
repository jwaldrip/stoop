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
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/jwaldrip/stoop/collector/internal/hosted"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type config struct {
	project, port, app, client, appKey, oauth string
	key                                       []byte
	owners                                    map[string]struct{}
	repositories                              map[string]string
	publish, views                            bool
}

func validID(id string) bool {
	if len(id) == 0 || len(id) > 16 || id[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(id, 10, 64)
	return err == nil
}

func readConfig() (config, error) {
	var c config
	for _, name := range []string{"FIRESTORE_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST"} {
		if _, ok := os.LookupEnv(name); ok {
			return c, errors.New("emulator configuration forbidden")
		}
	}
	c.port = os.Getenv("PORT")
	if c.port == "" {
		c.port = "8080"
	}
	n, err := strconv.Atoi(c.port)
	if err != nil || n < 1 || n > 65535 {
		return c, errors.New("invalid port")
	}
	for name, dest := range map[string]*bool{"PUBLISH_ACCEPTED": &c.publish, "VIEWS_ACCEPTED": &c.views} {
		value := os.Getenv(name)
		if value != "" {
			*dest, err = strconv.ParseBool(value)
			if err != nil {
				return config{}, errors.New("invalid switch")
			}
		}
	}
	rawOwners := os.Getenv("REPORTS_OWNERS")
	if rawOwners != "" {
		c.owners = make(map[string]struct{})
		for id := range strings.SplitSeq(rawOwners, ",") {
			_, duplicate := c.owners[id]
			if !validID(id) || duplicate || len(c.owners) >= 100 {
				return config{}, errors.New("invalid reports owners")
			}
			c.owners[id] = struct{}{}
		}
	}
	if raw := os.Getenv("REPORTS_REPOSITORIES"); raw != "" {
		c.repositories = make(map[string]string)
		for pair := range strings.SplitSeq(raw, ",") {
			owner, repo, ok := strings.Cut(pair, "/")
			_, duplicate := c.repositories[repo]
			_, overlap := c.owners[owner]
			if !ok || !validID(owner) || !validID(repo) || duplicate || overlap || len(c.repositories) >= 100 {
				return config{}, errors.New("invalid reports repositories")
			}
			c.repositories[repo] = owner
		}
	}
	if !c.publish && !c.views {
		return c, nil
	}
	if len(c.owners) == 0 {
		return config{}, errors.New("missing reports owners")
	}
	c.project = os.Getenv("GOOGLE_CLOUD_PROJECT")
	c.app = os.Getenv("GITHUB_APP_ID")
	c.client = os.Getenv("GITHUB_CLIENT_ID")
	c.appKey = os.Getenv("APP_KEY")
	c.oauth = os.Getenv("OAUTH_SECRET")
	if c.project == "" || os.Getenv("FIRESTORE_DATABASE") != "reports" || os.Getenv("PUBLIC_ORIGIN") != "https://reports.stoop.build" || os.Getenv("PUBLISH_AUDIENCE") != "https://reports.stoop.build/v1/runs" || c.app == "" || c.client == "" || c.appKey == "" || c.oauth == "" {
		return config{}, errors.New("invalid reports configuration")
	}
	if v, e := strconv.ParseInt(c.app, 10, 64); e != nil || v <= 0 {
		return config{}, errors.New("invalid app id")
	}
	raw := os.Getenv("SESSION_KEY")
	c.key, err = base64.StdEncoding.DecodeString(raw)
	if err != nil {
		c.key, err = base64.RawURLEncoding.DecodeString(raw)
	}
	if err != nil || len(c.key) != 32 {
		return config{}, errors.New("invalid session key")
	}
	return c, nil
}

func run() error {
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var handler http.Handler = &hosted.Handler{}
	if cfg.publish || cfg.views {
		gh, e := hosted.NewGitHub(cfg.app, cfg.client, cfg.oauth, cfg.appKey)
		if e != nil {
			return errors.New("invalid application configuration")
		}
		db, e := firestore.NewClientWithDatabase(ctx, cfg.project, "reports")
		if e != nil {
			return errors.New("cannot initialize datastore")
		}
		defer db.Close()
		reports, e := hosted.NewHandler(hosted.NewStore(db), oidc.New("https://reports.stoop.build/v1/runs"), gh, cfg.key, cfg.client, cfg.owners, cfg.repositories, cfg.publish, cfg.views)
		if e != nil {
			return errors.New("invalid session configuration")
		}
		reports.EnableMetrics()
		handler = reports
	}
	server := &http.Server{Addr: net.JoinHostPort("", cfg.port), Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), DisableGeneralOptionsHandler: true}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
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
		fmt.Fprintln(os.Stderr, "stoop-reports:", err)
		os.Exit(1)
	}
}
