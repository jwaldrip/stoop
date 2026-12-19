package main

import (
	"context"
	"encoding/json"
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
	"strings"
	"syscall"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/passes"
	"google.golang.org/api/iamcredentials/v1"
)

type config struct {
	project, database, bucket, origin, account, port string
	enabled, sealed                                  bool
	idle                                             time.Duration
	requestsPerSecond                                int
	repositories                                     map[string]int64
	providers                                        ciauth.Config
}

// A null quota selects the documented default. IDs and explicit limits are
// configured together, and duplicate keys fail closed.
func parseRepositories(raw string, verifier *ciauth.Verifier) (map[string]int64, error) {
	invalid := errors.New("invalid repository allowlist or quota")
	d := json.NewDecoder(strings.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, invalid
	}
	repos := make(map[string]int64)
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, invalid
		}
		id, ok := token.(string)
		if !ok {
			return nil, invalid
		}
		if !verifier.ValidTenant(id) {
			return nil, invalid
		}
		if _, duplicate := repos[id]; duplicate {
			return nil, invalid
		}
		var quota *int64
		if err := d.Decode(&quota); err != nil {
			return nil, invalid
		}
		value := passes.RepoQuota
		if quota != nil {
			value = *quota
		}
		if value <= 0 {
			return nil, invalid
		}
		repos[id] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(repos) == 0 {
		return nil, invalid
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid
	}
	return repos, nil
}

func readConfig() (config, error) {
	var c config
	if _, ok := os.LookupEnv("FIRESTORE_EMULATOR_HOST"); ok {
		return c, errors.New("emulator configuration is forbidden")
	}
	if _, ok := os.LookupEnv("STORAGE_EMULATOR_HOST"); ok {
		return c, errors.New("emulator configuration is forbidden")
	}
	for _, name := range []string{"GOOGLE_CLOUD_PROJECT", "FIRESTORE_DATABASE", "PASSES_BUCKET", "PASSES_ORIGIN", "PASSES_ACCOUNT", "PASSES_REPOSITORIES", "PASSES_ENABLED", "PORT"} {
		if os.Getenv(name) == "" {
			return c, errors.New("required configuration missing")
		}
	}
	c.project = os.Getenv("GOOGLE_CLOUD_PROJECT")
	c.database = os.Getenv("FIRESTORE_DATABASE")
	c.bucket = os.Getenv("PASSES_BUCKET")
	c.origin = os.Getenv("PASSES_ORIGIN")
	c.account = os.Getenv("PASSES_ACCOUNT")
	c.port = os.Getenv("PORT")
	var err error
	c.enabled, err = strconv.ParseBool(os.Getenv("PASSES_ENABLED"))
	if err != nil {
		return config{}, errors.New("invalid pass switch")
	}
	if raw, ok := os.LookupEnv("PASSES_SEALED"); ok {
		c.sealed, err = strconv.ParseBool(raw)
		if err != nil {
			return config{}, errors.New("invalid sealed switch")
		}
	}
	c.requestsPerSecond = 10
	if raw, ok := os.LookupEnv("PASSES_REQUESTS_PER_SECOND"); ok {
		c.requestsPerSecond, err = strconv.Atoi(raw)
		if err != nil || c.requestsPerSecond < 1 || c.requestsPerSecond > 30 {
			return config{}, errors.New("invalid pass request rate")
		}
	}
	c.idle = passes.Retention
	if raw, ok := os.LookupEnv("PASSES_IDLE_DAYS"); ok {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 || days > int(passes.Retention/(24*time.Hour)) {
			return config{}, errors.New("invalid pass idle window")
		}
		c.idle = time.Duration(days) * 24 * time.Hour
	}
	parsed, err := url.Parse(c.origin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return config{}, errors.New("invalid pass origin")
	}
	port, err := strconv.Atoi(c.port)
	if err != nil || port < 1 || port > 65535 {
		return config{}, errors.New("invalid port")
	}
	c.providers, err = ciauth.ParseProviders(os.Getenv("PASSES_PROVIDERS"), c.origin)
	if err != nil {
		return config{}, err
	}
	verifier, err := ciauth.New(c.providers, oidc.New(c.origin))
	if err != nil {
		return config{}, err
	}
	c.repositories, err = parseRepositories(os.Getenv("PASSES_REPOSITORIES"), verifier)
	if err != nil {
		return config{}, err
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
	db, err := firestore.NewClientWithDatabase(ctx, cfg.project, cfg.database)
	if err != nil {
		return errors.New("cannot initialize datastore")
	}
	defer db.Close()
	objects, err := storage.NewClient(ctx)
	if err != nil {
		return errors.New("cannot initialize object store")
	}
	defer objects.Close()
	iam, err := iamcredentials.NewService(ctx)
	if err != nil {
		return errors.New("cannot initialize signer")
	}
	verifier, err := ciauth.New(cfg.providers, oidc.New(cfg.origin))
	if err != nil {
		return err
	}
	handler := &passes.Handler{
		Enabled: cfg.enabled, Sealed: cfg.sealed, Idle: cfg.idle, Verifier: verifier,
		Index: &passes.Firestore{Client: db, RequestsPerSecond: cfg.requestsPerSecond}, Allowlist: cfg.repositories,
		Blobs: &passes.GCS{Client: objects, Bucket: cfg.bucket, ServiceAccount: cfg.account, IAM: iam, Sealed: cfg.sealed, Idle: cfg.idle},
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
		fmt.Fprintln(os.Stderr, "stoop-passes:", err)
		os.Exit(1)
	}
}
