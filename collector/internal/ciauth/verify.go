// Package ciauth verifies CI identities for the pass service.
package ciauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/oidc"
)

type Provider string

const (
	GitHub    Provider = "github"
	GitLab    Provider = "gitlab"
	CircleCI  Provider = "circleci"
	Buildkite Provider = "buildkite"
	Bitbucket Provider = "bitbucket"
	// stoopSigned marks a token Stoop issued itself. No Identity carries it:
	// the token names the code host whose repository it is for.
	stoopSigned Provider = "stoop"
)

// stoopIssuer signs identities for CI without OIDC and for laptops.
const stoopIssuer = "https://reports.stoop.build"

// Each Bitbucket workspace is its own issuer, so a token names one that no
// configuration lists. The host is fixed here, and only a bounded number of
// workspaces' keys are held.
const maxBitbucketKeys = 512

// Discovery runs before a signature can be checked, so requests naming
// workspaces that have never signed anything get a small share of the cache
// and of each minute's fetches.
const (
	maxUnprovenKeys = 64
	coldPerMinute   = 60
)

// Stoop's own tokens live ten minutes, and its keys are read again soon enough
// that withdrawing one takes effect in minutes.
const (
	stoopLifetime = 600
	stoopKeyCache = 5 * time.Minute
)

var bitbucketIssuer = regexp.MustCompile(`^https://api\.bitbucket\.org/2\.0/workspaces/[A-Za-z0-9_-]{1,128}/pipelines-config/identity/oidc$`)

// A Bitbucket step has one token for every audience it declares, so a step that
// shares passes and publishes history names both of these in it.
var stoopAudiences = []string{"https://passes.stoop.build", "https://reports.stoop.build/v1/jobs"}

const (
	githubIssuer    = "https://token.actions.githubusercontent.com"
	buildkiteIssuer = "https://agent.buildkite.com"
	circleIssuer    = "https://oidc.circleci.com"
)

// ErrUntrusted marks a genuine token whose job runs code from outside its project.
var ErrUntrusted = errors.New("untrusted job")

// writerEvents are the GitHub events whose jobs may write, the same list as
// action/src/lib/own-run.js. A job from any other event reads passes only. The
// token names no head repository, so a pull request is trusted on GitHub's
// rule that a fork's run gets no identity token.
var writerEvents = map[string]bool{
	"push": true, "merge_group": true, "workflow_dispatch": true, "repository_dispatch": true, "schedule": true,
	"release": true, "create": true, "delete": true, "deployment": true, "deployment_status": true,
	"pull_request": true, "pull_request_review": true, "pull_request_review_comment": true,
}

var (
	uuid    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	decimal = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	// A CircleCI checkout source as host/path, and as its part of a tenant
	// key, which cannot hold a slash.
	circleSource = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9_.-]+)+$`)
	circleKey    = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(~[A-Za-z0-9_.-]+)+$`)
	// stoopKeyID is the form of the key IDs the reports service publishes.
	stoopKeyID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

// CircleTenant is the key of one CircleCI project building one source. A
// fork's build carries the upstream project's identity and its own source, so
// it gets a key of its own.
func CircleTenant(org, project, source string) (string, bool) {
	if !uuid.MatchString(org) || !uuid.MatchString(project) || !circleSource.MatchString(source) {
		return "", false
	}
	return "circleci:" + org + ":" + project + ":" + strings.ReplaceAll(source, "/", "~"), true
}

type Identity struct {
	Provider                                                                            Provider
	Tenant, RunID, Repository                                                           string
	RunAttempt                                                                          int64
	Issuer, Subject, Ref, SHA, Actor, Config, JobID, JobWorkflowRef, WorkflowSHA, Event string
	ExpiresAt                                                                           int64
	// IssuedAt is when the token was signed. It is zero for GitHub, whose
	// reports do not order by it.
	IssuedAt int64
	// Source is the signed code location as host/path, and Visibility the
	// signed project visibility. Either is empty when the token names none.
	Source, Visibility string
	// Bitbucket addresses the pipeline by a different UUID from its run.
	// Only the reporting client uses this optional, signed REST resource ID.
	PipelineID string
	// OwnerID is the provider's stable id of the account that holds the
	// project: a GitHub owner, a GitLab namespace or an organization.
	OwnerID string
	// Trusted reports whether the job may write.
	Trusted bool
}
type Config struct {
	Audience string
	// JobAudience is a second accepted audience, empty when there is none.
	JobAudience string
	// GitLab lists the accepted instance origins. It comes from reviewed
	// configuration only, so a token cannot choose what the service fetches.
	GitLab    []string
	CircleCI  *CircleCIConfig
	Buildkite bool
	Bitbucket bool
	// Stoop accepts the reports service's own tokens.
	Stoop bool
	// StoopDeniedKeys lists IDs of Stoop signing keys refused outright,
	// whatever the cached or published key set says.
	StoopDeniedKeys []string
}

// CircleCIConfig accepts root issuer tokens. An OrgID restricts them to that
// organization and also accepts its organization issuer.
type (
	CircleCIConfig struct{ OrgID string }
	keyCache       struct {
		keys          map[string]*rsa.PublicKey
		expires, next time.Time
		failed        bool
		invalid       bool
		pending       chan struct{} // Closed when the fetch in flight ends.
		proven        bool          // A token of this issuer has verified.
		added         time.Time
	}
)

type Verifier struct {
	cfg    Config
	github interface {
		Verify(context.Context, string) (oidc.Identity, error)
	}
	client *http.Client
	now    func() time.Time
	mu     sync.Mutex
	caches map[string]*keyCache
	// Workspaces first asked about in the minute that began at coldSince.
	coldSince time.Time
	cold      int
}

func validIssuer(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.Host == strings.ToLower(u.Host) && u.Hostname() != "" && !strings.Contains(u.Host, "%")
}

// New expects github to accept the same audiences as cfg.
func New(cfg Config, github *oidc.Verifier) (*Verifier, error) {
	if cfg.Audience == "" || github == nil {
		return nil, errors.New("invalid authentication configuration")
	}
	for i, issuer := range cfg.GitLab {
		if !validIssuer(issuer) || issuer == githubIssuer || issuer == buildkiteIssuer || issuer == stoopIssuer || strings.HasPrefix(issuer, circleIssuer) || slices.Contains(cfg.GitLab[:i], issuer) {
			return nil, errors.New("invalid GitLab issuer")
		}
	}
	if cfg.CircleCI != nil && cfg.CircleCI.OrgID != "" && !uuid.MatchString(cfg.CircleCI.OrgID) {
		return nil, errors.New("invalid CircleCI organization")
	}
	for _, kid := range cfg.StoopDeniedKeys {
		if !stoopKeyID.MatchString(kid) {
			return nil, errors.New("invalid denied Stoop key")
		}
	}
	return &Verifier{cfg: cfg, github: github, client: &http.Client{Timeout: 1500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, now: time.Now, caches: map[string]*keyCache{}}, nil
}

// ValidTenant ensures allowlist keys belong to configured providers and hosts.
func (v *Verifier) ValidTenant(s string) bool {
	if decimal.MatchString(s) {
		return true
	}
	p := strings.Split(s, ":")
	switch {
	case len(p) >= 3 && p[0] == "gitlab":
		host := strings.Join(p[1:len(p)-1], ":")
		return decimal.MatchString(p[len(p)-1]) && slices.ContainsFunc(v.cfg.GitLab, func(issuer string) bool {
			return issuer == "https://"+host
		})
	case p[0] == "circleci" && v.cfg.CircleCI != nil:
		p = strings.SplitN(s, ":", 4)
		return len(p) == 4 && uuid.MatchString(p[1]) && (v.cfg.CircleCI.OrgID == "" || p[1] == v.cfg.CircleCI.OrgID) && uuid.MatchString(p[2]) && circleKey.MatchString(p[3])
	case len(p) == 3 && (p[0] == "buildkite" && v.cfg.Buildkite || p[0] == "bitbucket" && v.cfg.Bitbucket):
		return uuid.MatchString(p[1]) && uuid.MatchString(p[2])
	}
	return false
}

func object(b []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, oidc.ErrInvalid
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, e = d.Token()
		if e != nil {
			return nil, oidc.ErrInvalid
		}
		k, ok := t.(string)
		if !ok {
			return nil, oidc.ErrInvalid
		}
		if _, ok = m[k]; ok {
			return nil, oidc.ErrInvalid
		}
		var x json.RawMessage
		if d.Decode(&x) != nil {
			return nil, oidc.ErrInvalid
		}
		m[k] = x
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return nil, oidc.ErrInvalid
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return nil, oidc.ErrInvalid
	}
	return m, nil
}

func str(m map[string]json.RawMessage, k string) (string, error) {
	var s string
	if len(m[k]) == 0 || json.Unmarshal(m[k], &s) != nil || s == "" {
		return "", oidc.ErrInvalid
	}
	return s, nil
}

func num(m map[string]json.RawMessage, k string) (int64, error) {
	var n int64
	if len(m[k]) == 0 || bytes.Equal(m[k], []byte("null")) || json.Unmarshal(m[k], &n) != nil {
		return 0, oidc.ErrInvalid
	}
	return n, nil
}

func optional(m map[string]json.RawMessage, k string) (string, error) {
	raw, ok := m[k]
	if !ok || bytes.Equal(raw, []byte("null")) {
		return "", nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", oidc.ErrInvalid
	}
	return value, nil
}

// Source reduces a repository location, such as a clone URL, to host/path.
func Source(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 512 || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return "", false
	}
	var host, path string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh" && u.Scheme != "git") || u.RawQuery != "" || u.Fragment != "" {
			return "", false
		}
		host, path = u.Host, u.Path
	} else {
		// host/path, host:port/path or the scp form [user@]host:path.
		head, tail, colon := strings.Cut(raw, ":")
		first, _, _ := strings.Cut(tail, "/")
		_, notPort := strconv.ParseUint(first, 10, 16)
		if colon && !strings.Contains(head, "/") && (strings.Contains(head, "@") || notPort != nil) {
			host, path = head[strings.LastIndex(head, "@")+1:], tail
		} else {
			host, path, _ = strings.Cut(raw, "/")
		}
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || strings.ContainsAny(host, "@/?#\\") {
		return "", false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
	}
	return strings.ToLower(host) + "/" + path, true
}

func (v *Verifier) Verify(ctx context.Context, token string) (Identity, error) {
	var zero Identity
	if len(token) == 0 || len(token) > 8192 {
		return zero, oidc.ErrInvalid
	}
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return zero, oidc.ErrInvalid
	}
	enc := base64.RawURLEncoding.Strict()
	head, e := enc.DecodeString(p[0])
	if e != nil {
		return zero, oidc.ErrInvalid
	}
	payload, e := enc.DecodeString(p[1])
	if e != nil {
		return zero, oidc.ErrInvalid
	}
	sig, e := enc.DecodeString(p[2])
	if e != nil || len(sig) == 0 {
		return zero, oidc.ErrInvalid
	}
	h, e := object(head)
	if e != nil {
		return zero, e
	}
	f, e := object(payload)
	if e != nil {
		return zero, e
	}
	iss, e := str(f, "iss")
	if e != nil {
		return zero, e
	}
	if iss == githubIssuer {
		g, e := v.github.Verify(ctx, token)
		if e != nil {
			return zero, e
		}
		attempt, e := strconv.ParseInt(g.RunAttempt, 10, 64)
		if e != nil || attempt < 1 || g.RunID == "" {
			return zero, oidc.ErrInvalid
		}
		subject, e := optional(f, "sub")
		if e != nil {
			return zero, e
		}
		return Identity{
			Provider: GitHub, Tenant: g.RepositoryID, Repository: g.Repository, RunID: g.RunID, RunAttempt: attempt, Issuer: iss, Subject: subject, Config: g.WorkflowRef, Ref: g.Ref, SHA: g.SHA, Actor: g.Actor, JobID: g.CheckRunID, JobWorkflowRef: g.JobWorkflowRef, WorkflowSHA: g.WorkflowSHA, Event: g.EventName, ExpiresAt: g.ExpiresAt,
			Source: "github.com/" + g.Repository, Visibility: g.Visibility, OwnerID: g.OwnerID, Trusted: writerEvents[g.EventName],
		}, nil
	}
	var provider Provider
	switch {
	case slices.Contains(v.cfg.GitLab, iss):
		provider = GitLab
	case v.cfg.CircleCI != nil && (iss == circleIssuer || (v.cfg.CircleCI.OrgID != "" && iss == circleIssuer+"/org/"+v.cfg.CircleCI.OrgID)):
		provider = CircleCI
	case v.cfg.Buildkite && iss == buildkiteIssuer:
		provider = Buildkite
	case v.cfg.Bitbucket && bitbucketIssuer.MatchString(iss):
		provider = Bitbucket
	case v.cfg.Stoop && iss == stoopIssuer:
		provider = stoopSigned
	default:
		return zero, oidc.ErrInvalid
	}
	alg, e := str(h, "alg")
	if e != nil || alg != "RS256" {
		return zero, oidc.ErrInvalid
	}
	if _, ok := h["crit"]; ok {
		return zero, oidc.ErrInvalid
	}
	kid, e := str(h, "kid")
	if e != nil || len(kid) > 128 {
		return zero, oidc.ErrInvalid
	}
	if provider == stoopSigned && slices.Contains(v.cfg.StoopDeniedKeys, kid) {
		return zero, oidc.ErrInvalid
	}
	if !v.audienceNamed(provider, f["aud"]) {
		return zero, oidc.ErrInvalid
	}
	exp, e := num(f, "exp")
	if e != nil {
		return zero, e
	}
	iat, e := num(f, "iat")
	if e != nil {
		return zero, e
	}
	now := v.now().Unix()
	if exp <= now-60 || iat > now+60 || provider == stoopSigned && (exp <= iat || exp-iat > stoopLifetime) {
		return zero, oidc.ErrInvalid
	}
	if _, ok := f["nbf"]; ok {
		nbf, e := num(f, "nbf")
		if e != nil || nbf > now+60 {
			return zero, oidc.ErrInvalid
		}
	}
	sub, e := str(f, "sub")
	if e != nil {
		return zero, e
	}
	id := Identity{Provider: provider, Issuer: iss, Subject: sub, RunAttempt: 1, IssuedAt: iat, ExpiresAt: exp, Trusted: true}
	outsider := false
	switch provider {
	case GitLab:
		project, e := str(f, "project_id")
		if e != nil || !decimal.MatchString(project) {
			return zero, oidc.ErrInvalid
		}
		run, e := str(f, "pipeline_id")
		if e != nil || !decimal.MatchString(run) {
			return zero, oidc.ErrInvalid
		}
		u, _ := url.Parse(iss)
		id.Tenant = "gitlab:" + u.Host + ":" + project
		id.RunID = run
		// project_id is the source project, so a fork normally has its own
		// tenant. A job running elsewhere on its behalf runs outside code.
		for _, claim := range []string{"job_project_id", "source_project_id"} {
			other, e := optional(f, claim)
			if e != nil {
				return zero, e
			}
			outsider = outsider || (other != "" && other != project)
		}
		path, e := optional(f, "project_path")
		if e != nil {
			return zero, e
		}
		if path != "" {
			id.Source = u.Host + "/" + path
		}
		if id.Visibility, e = optional(f, "project_visibility"); e != nil {
			return zero, e
		}
		if id.OwnerID, e = optional(f, "namespace_id"); e != nil {
			return zero, e
		}
	case CircleCI:
		org, e := str(f, "oidc.circleci.com/org-id")
		if e != nil || !uuid.MatchString(org) || (v.cfg.CircleCI.OrgID != "" && org != v.cfg.CircleCI.OrgID) {
			return zero, oidc.ErrInvalid
		}
		checkout, e := str(f, "oidc.circleci.com/checkout-source")
		if e != nil {
			return zero, e
		}
		id.OwnerID = org
		id.Source, _ = Source(checkout)
		project, e := str(f, "oidc.circleci.com/project-id")
		if e != nil {
			return zero, e
		}
		run, e := str(f, "oidc.circleci.com/workflow-id")
		if e != nil || !uuid.MatchString(run) {
			return zero, oidc.ErrInvalid
		}
		tenant, ok := CircleTenant(org, project, id.Source)
		if !ok {
			return zero, oidc.ErrInvalid
		}
		id.Tenant = tenant
		id.RunID = run
	case Buildkite:
		org, e := str(f, "organization_id")
		if e != nil || !uuid.MatchString(org) {
			return zero, oidc.ErrInvalid
		}
		id.OwnerID = org
		project, e := str(f, "pipeline_id")
		if e != nil || !uuid.MatchString(project) {
			return zero, oidc.ErrInvalid
		}
		run, e := num(f, "build_number")
		if e != nil || run < 1 {
			return zero, oidc.ErrInvalid
		}
		id.Tenant = "buildkite:" + org + ":" + project
		id.RunID = strconv.FormatInt(run, 10)
	case Bitbucket:
		workspace, e := bitbucketUUID(f, "workspaceUuid")
		if e != nil {
			return zero, e
		}
		repository, e := bitbucketUUID(f, "repositoryUuid")
		if e != nil {
			return zero, e
		}
		step, e := bitbucketUUID(f, "stepUuid")
		if e != nil {
			return zero, e
		}
		run, e := bitbucketUUID(f, "pipelineRunUuid")
		if _, ok := f["pipelineRunUuid"]; !ok {
			run, e = bitbucketUUID(f, "pipelineUuid")
		}
		if e != nil {
			return zero, e
		}
		id.OwnerID = workspace
		id.Tenant = "bitbucket:" + workspace + ":" + repository
		id.RunID = run
		id.JobID = step
		id.PipelineID, _ = bitbucketUUID(f, "pipelineUuid")
		// The token names no repository path. Bitbucket serves a repository
		// by the two IDs it does sign.
		id.Source = BitbucketSource(workspace, repository)
		if id.Visibility, e = bitbucketVisibility(f["isPrivateRepository"]); e != nil {
			return zero, e
		}
	case stoopSigned:
		if e := v.stoopClaims(f, &id); e != nil {
			return zero, e
		}
	}
	fields := map[string]*string{}
	switch provider {
	case GitLab:
		fields = map[string]*string{"ref": &id.Ref, "sha": &id.SHA, "user_login": &id.Actor, "ci_config_ref_uri": &id.Config, "job_id": &id.JobID, "ci_config_sha": &id.WorkflowSHA, "pipeline_source": &id.Event}
	case CircleCI:
		fields = map[string]*string{"oidc.circleci.com/job-id": &id.JobID, "oidc.circleci.com/checkout-ref": &id.Ref}
	case Buildkite:
		fields = map[string]*string{"build_branch": &id.Ref, "build_commit": &id.SHA, "job_id": &id.JobID, "build_source": &id.Event}
	case Bitbucket:
		fields = map[string]*string{"branchName": &id.Ref, "commitSha": &id.SHA}
	}
	for k, dst := range fields {
		*dst, e = optional(f, k)
		if e != nil {
			return zero, e
		}
	}
	if provider == Buildkite {
		// Buildkite prefixes a fork's branch with its owner and a colon,
		// which no git branch name holds. Its tokens name forks no other way.
		id.Trusted = id.Ref != "" && !strings.Contains(id.Ref, ":")
	}
	key, e := v.key(ctx, iss, kid)
	if e != nil {
		return zero, e
	}
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return zero, oidc.ErrInvalid
	}
	if provider == Bitbucket {
		v.prove(iss)
	}
	if outsider {
		return zero, ErrUntrusted
	}
	return id, nil
}

// stoopClaims reads a Stoop-issued token. Its tenant and source take the
// forms that the code host's own CI tokens give, so both share one tenant, and
// only hosts this service is configured for are accepted.
func (v *Verifier) stoopClaims(f map[string]json.RawMessage, id *Identity) error {
	var provider, run string
	for claim, dst := range map[string]*string{"provider": &provider, "tenant": &id.Tenant, "source": &id.Source, "visibility": &id.Visibility, "owner_id": &id.OwnerID, "run_id": &run} {
		value, e := str(f, claim)
		if e != nil {
			return e
		}
		*dst = value
	}
	source, ok := Source(id.Source)
	if !ok || source != id.Source || !uuid.MatchString(run) || !slices.Contains([]string{"public", "private", "internal"}, id.Visibility) {
		return oidc.ErrInvalid
	}
	id.Provider, id.RunID = Provider(provider), run
	host, path, _ := strings.Cut(source, "/")
	switch id.Provider {
	case GitHub:
		ok = host == "github.com" && decimal.MatchString(id.Tenant)
		id.Repository = path
	case GitLab:
		project, found := strings.CutPrefix(id.Tenant, "gitlab:"+host+":")
		ok = found && decimal.MatchString(project) && slices.Contains(v.cfg.GitLab, "https://"+host)
	case Bitbucket:
		parts := strings.Split(id.Tenant, ":")
		ok = v.cfg.Bitbucket && len(parts) == 3 && parts[0] == "bitbucket" && uuid.MatchString(parts[1]) && uuid.MatchString(parts[2]) && source == BitbucketSource(parts[1], parts[2])
	default:
		ok = false
	}
	if !ok {
		return oidc.ErrInvalid
	}
	return nil
}

// audienceNamed reports whether a token is addressed to this service and to
// no one but Stoop and Bitbucket besides, so no one else can replay it here.
// Bitbucket puts a step's custom audiences beside its own workspace audience.
func (v *Verifier) audienceNamed(provider Provider, raw json.RawMessage) bool {
	ours := func(aud string) bool {
		return aud != "" && (aud == v.cfg.Audience || aud == v.cfg.JobAudience)
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return ours(one)
	}
	var many []string
	if provider != Bitbucket || json.Unmarshal(raw, &many) != nil {
		return false
	}
	named := false
	for _, aud := range many {
		switch {
		case ours(aud):
			named = true
		case !strings.HasPrefix(aud, "ari:cloud:bitbucket::workspace/") && !slices.Contains(stoopAudiences, aud):
			return false
		}
	}
	return named
}

// bitbucketUUID reads a claim Bitbucket writes as {uuid}.
func bitbucketUUID(f map[string]json.RawMessage, claim string) (string, error) {
	raw, err := str(f, claim)
	if err != nil {
		return "", err
	}
	inner, open := strings.CutPrefix(strings.ToLower(raw), "{")
	inner, closed := strings.CutSuffix(inner, "}")
	if !open || !closed || !uuid.MatchString(inner) {
		return "", oidc.ErrInvalid
	}
	return inner, nil
}

// BitbucketSource is the host/path at which Bitbucket serves a repository
// named by its workspace and repository IDs.
func BitbucketSource(workspace, repository string) string {
	return "bitbucket.org/{" + workspace + "}/{" + repository + "}"
}

// bitbucketVisibility reads isPrivateRepository, which Atlassian's discovery
// document lists without a type. A token without it states no visibility.
func bitbucketVisibility(raw json.RawMessage) (string, error) {
	switch string(raw) {
	case "", "null":
		return "", nil
	case "true", `"true"`:
		return "private", nil
	case "false", `"false"`:
		return "public", nil
	}
	return "", oidc.ErrInvalid
}

type jwk struct{ Kty, Kid, Alg, Use, N, E string }

func (v *Verifier) get(ctx context.Context, u string) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if e != nil {
		return nil, oidc.ErrUnavailable
	}
	r, e := v.client.Do(req)
	if e != nil {
		return nil, oidc.ErrUnavailable
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, oidc.ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 65537))
	if e != nil || len(b) > 65536 {
		return nil, oidc.ErrUnavailable
	}
	return b, nil
}

// key returns an issuer's signing key, fetching its key set at most once a
// minute. Each issuer has one fetch in flight at a time, and waiting callers
// leave without stopping it.
func (v *Verifier) key(ctx context.Context, issuer, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.caches[issuer]
	if c == nil {
		if bitbucketIssuer.MatchString(issuer) && !v.roomForWorkspace() {
			return nil, oidc.ErrUnavailable
		}
		c = &keyCache{added: v.now()}
		v.caches[issuer] = c
	}
	for {
		now := v.now()
		if now.Before(c.expires) {
			if k := c.keys[kid]; k != nil {
				return k, nil
			}
		}
		if c.pending == nil {
			if now.Before(c.next) {
				if c.invalid {
					return nil, oidc.ErrInvalid
				}
				if c.failed || !now.Before(c.expires) {
					return nil, oidc.ErrUnavailable
				}
				return nil, oidc.ErrInvalid
			}
			c.next = now.Add(time.Minute)
			c.pending = make(chan struct{})
			go v.refresh(issuer, c)
		}
		done := c.pending
		v.mu.Unlock()
		select {
		case <-done:
			v.mu.Lock()
		case <-ctx.Done():
			v.mu.Lock()
			return nil, oidc.ErrUnavailable
		}
	}
}

// roomForWorkspace admits a workspace seen for the first time, evicting what
// it must. Workspaces that have signed a token are never evicted for one that
// has not while their keys are current. The caller holds mu.
func (v *Verifier) roomForWorkspace() bool {
	now := v.now()
	if now.Sub(v.coldSince) >= time.Minute {
		v.coldSince, v.cold = now, 0
	}
	if v.cold >= coldPerMinute {
		return false
	}
	held, unproven, oldest := 0, 0, ""
	for issuer, c := range v.caches {
		if !bitbucketIssuer.MatchString(issuer) {
			continue
		}
		held++
		if !c.proven {
			unproven++
			if c.pending == nil && (oldest == "" || c.added.Before(v.caches[oldest].added)) {
				oldest = issuer
			}
		}
	}
	if unproven >= maxUnprovenKeys {
		if oldest == "" {
			return false
		}
		delete(v.caches, oldest)
		held--
	}
	if held >= maxBitbucketKeys {
		for issuer, c := range v.caches {
			if c.pending == nil && !now.Before(c.expires) && bitbucketIssuer.MatchString(issuer) {
				delete(v.caches, issuer)
				held--
			}
		}
	}
	if held >= maxBitbucketKeys {
		return false
	}
	v.cold++
	return true
}

func (v *Verifier) prove(issuer string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if c := v.caches[issuer]; c != nil {
		c.proven = true
	}
}

func (v *Verifier) refresh(issuer string, c *keyCache) {
	// Bound discovery and key retrieval together, not each independently.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	keys, err := v.fetch(ctx, issuer)
	v.mu.Lock()
	defer v.mu.Unlock()
	c.invalid = errors.Is(err, oidc.ErrInvalid)
	c.failed = err != nil
	if err == nil {
		hold := time.Hour
		if issuer == stoopIssuer {
			hold = stoopKeyCache
		}
		c.keys, c.expires = keys, v.now().Add(hold)
	}
	close(c.pending)
	c.pending = nil
}

// fetch reads an issuer's key set. oidc.ErrInvalid means the issuer names a
// key set it may not.
func (v *Verifier) fetch(ctx context.Context, issuer string) (map[string]*rsa.PublicKey, error) {
	b, e := v.get(ctx, issuer+"/.well-known/openid-configuration")
	if e != nil {
		return nil, e
	}
	var d struct {
		Issuer string `json:"issuer"`
		JWKS   string `json:"jwks_uri"`
	}
	if json.Unmarshal(b, &d) != nil || d.Issuer != issuer {
		return nil, oidc.ErrUnavailable
	}
	i, _ := url.Parse(issuer)
	u, e := url.Parse(d.JWKS)
	if e != nil || u.Scheme != "https" || u.Host != i.Host || u.User != nil || u.Fragment != "" {
		return nil, oidc.ErrInvalid
	}
	b, e = v.get(ctx, d.JWKS)
	if e != nil {
		return nil, e
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if json.Unmarshal(b, &doc) != nil || len(doc.Keys) > 256 {
		return nil, oidc.ErrUnavailable
	}
	keys := map[string]*rsa.PublicKey{}
	enc := base64.RawURLEncoding.Strict()
	for _, j := range doc.Keys {
		if j.Kty != "RSA" || j.Kid == "" || len(j.Kid) > 128 || (j.Alg != "" && j.Alg != "RS256") || (j.Use != "" && j.Use != "sig") {
			continue
		}
		n, e := enc.DecodeString(j.N)
		if e != nil || len(n) > 6144 {
			continue
		}
		ex, e := enc.DecodeString(j.E)
		if e != nil || !bytes.Equal(ex, []byte{1, 0, 1}) {
			continue
		}
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 {
			continue
		}
		if keys[j.Kid] != nil {
			return nil, oidc.ErrUnavailable
		}
		keys[j.Kid] = &rsa.PublicKey{N: modulus, E: 65537}
	}
	if len(keys) == 0 {
		return nil, oidc.ErrUnavailable
	}
	return keys, nil
}

// ParseProviders accepts only the documented provider configuration shape.
func ParseProviders(raw, audience string) (Config, error) {
	c := Config{Audience: audience}
	if raw == "" {
		return c, nil
	}
	m, e := object([]byte(raw))
	if e != nil {
		return c, errors.New("invalid providers")
	}
	for k, b := range m {
		f, e := object(b)
		if e != nil {
			return c, errors.New("invalid providers")
		}
		switch k {
		case "gitlab":
			if len(f) != 1 {
				return c, errors.New("invalid providers")
			}
			if raw, ok := f["issuers"]; ok {
				if json.Unmarshal(raw, &c.GitLab) != nil || len(c.GitLab) == 0 {
					return c, errors.New("invalid providers")
				}
				continue
			}
			s, e := str(f, "issuer")
			if e != nil {
				return c, e
			}
			c.GitLab = []string{s}
		case "circleci":
			c.CircleCI = &CircleCIConfig{}
			if len(f) == 0 {
				continue
			}
			s, e := str(f, "org_id")
			if e != nil || len(f) != 1 {
				return c, errors.New("invalid providers")
			}
			c.CircleCI.OrgID = s
		case "buildkite":
			if len(f) != 0 {
				return c, errors.New("invalid providers")
			}
			c.Buildkite = true
		case "bitbucket":
			if len(f) != 0 {
				return c, errors.New("invalid providers")
			}
			c.Bitbucket = true
		case "stoop":
			if raw, ok := f["denied_keys"]; ok {
				if len(f) != 1 || json.Unmarshal(raw, &c.StoopDeniedKeys) != nil {
					return c, errors.New("invalid providers")
				}
			} else if len(f) != 0 {
				return c, errors.New("invalid providers")
			}
			c.Stoop = true
		default:
			return c, fmt.Errorf("invalid provider %q", k)
		}
	}
	return c, nil
}
