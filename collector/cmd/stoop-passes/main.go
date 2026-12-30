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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/passes"
	"github.com/jwaldrip/stoop/collector/internal/publicrepo"
	"google.golang.org/api/iamcredentials/v1"
	"google.golang.org/api/idtoken"
)

type config struct {
	project, database, bucket, origin, account, port string
	enabled, sealed                                  bool
	idle                                             time.Duration
	requestsPerSecond                                int
	repositories                                     map[string]*int64
	providers                                        ciauth.Config
	open                                             bool
	openDailyBytes, openQuotaBytes                   int64
	openRequestsPerSecond                            int
	openTenant, openPool                             passes.Limits
	release                                          map[ciauth.Provider]bool
	deny                                             map[string]bool
	reportsAccount                                   string
}

// reportsCaller accepts Google identity tokens of the reports service's
// account, minted for the pin path, or nothing while no account is set.
func reportsCaller(c config) func(context.Context, string) error {
	if c.reportsAccount == "" {
		return nil
	}
	return func(ctx context.Context, token string) error {
		payload, err := idtoken.Validate(ctx, token, c.origin+passes.PinPath)
		if err != nil {
			return err
		}
		if payload.Claims["email"] != c.reportsAccount || payload.Claims["email_verified"] != true {
			return errors.New("not the reports account")
		}
		return nil
	}
}

// Providers whose public projects may be given a hosted key, unless
// PASSES_KEY_RELEASE_PROVIDERS names others. Bitbucket is only given one when
// named there.
const releaseProviders = "github,gitlab,circleci,buildkite"

// readRelease reads the hosted key release switch. Keys reach only hosted,
// sealed clients, so both must be on.
func readRelease(c *config) error {
	raw, ok := os.LookupEnv("PASSES_KEY_RELEASE")
	if !ok {
		return nil
	}
	on, err := strconv.ParseBool(raw)
	if err != nil {
		return errors.New("invalid key release switch")
	}
	if !on {
		return nil
	}
	if c.providers.JobAudience == "" || !c.sealed {
		return errors.New("key release requires job sessions and sealing")
	}
	list, ok := os.LookupEnv("PASSES_KEY_RELEASE_PROVIDERS")
	if !ok {
		list = releaseProviders
	}
	c.release = map[ciauth.Provider]bool{}
	for name := range strings.SplitSeq(list, ",") {
		if name != string(ciauth.Bitbucket) && !slices.Contains(strings.Split(releaseProviders, ","), name) {
			return errors.New("invalid key release providers")
		}
		c.release[ciauth.Provider(name)] = true
	}
	return nil
}

const uuidPattern = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

// A deny entry is checked for shape alone, so it survives its provider being
// turned off.
var tenantPattern = regexp.MustCompile(`^([1-9][0-9]{0,19}|gitlab:[a-z0-9.-]+(:[0-9]+)?:[1-9][0-9]{0,19}|(buildkite|bitbucket):` + uuidPattern + `:` + uuidPattern +
	`|circleci:` + uuidPattern + `:` + uuidPattern + `(:[a-z0-9.-]+(:[0-9]+)?(~[A-Za-z0-9_.-]+)+)?)$`)

func validAudience(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func readAdmission(c *config) error {
	switch os.Getenv("PASSES_ADMISSION") {
	case "", "allowlist":
	case "open":
		c.open = true
	default:
		return errors.New("invalid pass admission")
	}
	if raw := os.Getenv("PASSES_OPEN_DAILY_BYTES"); raw != "" {
		var err error
		c.openDailyBytes, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || c.openDailyBytes <= 0 {
			return errors.New("invalid open daily byte ceiling")
		}
	}
	if c.open && c.openDailyBytes == 0 {
		return errors.New("open admission requires a daily byte ceiling")
	}
	if raw := os.Getenv("PASSES_OPEN_QUOTA_BYTES"); raw != "" {
		var err error
		c.openQuotaBytes, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || c.openQuotaBytes <= 0 {
			return errors.New("invalid open project quota")
		}
	}
	if raw := os.Getenv("PASSES_OPEN_REQUESTS_PER_SECOND"); raw != "" {
		var err error
		c.openRequestsPerSecond, err = strconv.Atoi(raw)
		if err != nil || c.openRequestsPerSecond < 1 || c.openRequestsPerSecond > 30 {
			return errors.New("invalid open request rate")
		}
	}
	if err := readCeilings(c); err != nil {
		return err
	}
	if raw := os.Getenv("PASSES_DENY"); raw != "" {
		c.deny = map[string]bool{}
		for tenant := range strings.SplitSeq(raw, ",") {
			if !tenantPattern.MatchString(tenant) {
				return errors.New("invalid pass deny list")
			}
			c.deny[tenant] = true
		}
	}
	return nil
}

// readCeilings reads the daily limits of unlisted tenants without a plan. The
// defaults keep the service's cost bounded; OPERATIONS.md states the sums.
func readCeilings(c *config) error {
	c.openTenant = passes.Limits{DailyOperations: 900_000, DailyDownloadBytes: 256 << 20, MaxAgeDays: int(passes.Retention / (24 * time.Hour))}
	c.openPool = passes.Limits{DailyOperations: 9_000_000, DailyDownloadBytes: 2 << 30}
	maxAge := int64(c.openTenant.MaxAgeDays)
	for name, to := range map[string]*int64{
		"PASSES_OPEN_TENANT_DAILY_OPERATIONS":     &c.openTenant.DailyOperations,
		"PASSES_OPEN_TENANT_DAILY_DOWNLOAD_BYTES": &c.openTenant.DailyDownloadBytes,
		"PASSES_OPEN_DAILY_OPERATIONS":            &c.openPool.DailyOperations,
		"PASSES_OPEN_DAILY_DOWNLOAD_BYTES":        &c.openPool.DailyDownloadBytes,
		"PASSES_OPEN_MAX_AGE_DAYS":                &maxAge,
	} {
		raw := os.Getenv(name)
		if raw == "" {
			continue
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return errors.New("invalid open ceiling")
		}
		*to = n
	}
	if maxAge > int64(passes.Retention/(24*time.Hour)) {
		return errors.New("invalid open maximum age")
	}
	c.openTenant.MaxAgeDays = int(maxAge)
	return nil
}

// A null quota admits the tenant without an upload limit. A missing tenant
// is denied, and duplicate keys fail closed.
func parseRepositories(raw string, verifier *ciauth.Verifier) (map[string]*int64, error) {
	invalid := errors.New("invalid repository allowlist or quota")
	d := json.NewDecoder(strings.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, invalid
	}
	repos := make(map[string]*int64)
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
		if err := d.Decode(&quota); err != nil || (quota != nil && *quota <= 0) {
			return nil, invalid
		}
		repos[id] = quota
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
	if !validAudience(c.origin) {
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
	c.providers.JobAudience = os.Getenv("PASSES_JOB_AUDIENCE")
	if c.providers.JobAudience != "" && !validAudience(c.providers.JobAudience) {
		return config{}, errors.New("invalid job audience")
	}
	verifier, err := newVerifier(c.providers)
	if err != nil {
		return config{}, err
	}
	c.repositories, err = parseRepositories(os.Getenv("PASSES_REPOSITORIES"), verifier)
	if err != nil {
		return config{}, err
	}
	if err := readAdmission(&c); err != nil {
		return config{}, err
	}
	if err := readRelease(&c); err != nil {
		return config{}, err
	}
	c.reportsAccount = os.Getenv("PASSES_REPORTS_ACCOUNT")
	if c.reportsAccount != "" && (c.providers.JobAudience == "" || !strings.HasSuffix(c.reportsAccount, ".iam.gserviceaccount.com")) {
		return config{}, errors.New("pins require job sessions and a service account")
	}
	return c, nil
}

func newVerifier(providers ciauth.Config) (*ciauth.Verifier, error) {
	return ciauth.New(providers, oidc.New(providers.Audience, providers.JobAudience))
}

func run() error {
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := firestore.NewClientWithDatabase(ctx, cfg.project, cfg.database, passes.ClientOptions()...)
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
	verifier, err := newVerifier(cfg.providers)
	if err != nil {
		return err
	}
	index := &passes.Firestore{Client: db, RequestsPerSecond: cfg.requestsPerSecond}
	if cfg.open {
		index.Open = &passes.OpenTerms{Listed: cfg.repositories, DailyBytes: cfg.openDailyBytes, RequestsPerSecond: cfg.openRequestsPerSecond}
	}
	handler := &passes.Handler{
		Enabled: cfg.enabled, Sealed: cfg.sealed, Idle: cfg.idle, Verifier: verifier,
		Index: index, Allowlist: cfg.repositories, Open: cfg.open, OpenQuota: cfg.openQuotaBytes, Deny: cfg.deny,
		Meter:   &passes.Meter{Client: db, Open: cfg.openTenant, Pool: cfg.openPool},
		Release: cfg.release, Public: publicrepo.New(http.DefaultTransport), Reports: reportsCaller(cfg),
		Blobs: &passes.GCS{Client: objects, Bucket: cfg.bucket, ServiceAccount: cfg.account, IAM: iam, Sealed: cfg.sealed, Idle: cfg.idle},
	}
	// Hosted clients, which carry the job audience, start a session.
	if cfg.providers.JobAudience != "" {
		handler.Tenants = index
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
		last, stopWrite := context.WithTimeout(context.Background(), 3*time.Second)
		defer stopWrite()
		if handler.Meter.Flush(last) != nil {
			return errors.New("usage write failed")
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
