package hosted

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/identity"
	"github.com/jwaldrip/stoop/collector/internal/oidc"
	"github.com/jwaldrip/stoop/collector/internal/publicrepo"
)

// JobsAudience is the audience of a job report's identity token.
const JobsAudience = "https://reports.stoop.build/v1/jobs"

// Providers configures report publishing and reading beyond GitHub. The zero
// value serves neither.
type Providers struct {
	// GitLab maps each accepted instance host to its OAuth application ID.
	GitLab              map[string]string
	CircleCI, Buildkite bool
	Bitbucket           bool
	// BitbucketClientID and its secret turn on sign-in with Bitbucket. Empty
	// serves only public reports of Bitbucket projects.
	BitbucketClientID, BitbucketClientSecret string
	// Projects are the listed tenant keys. They publish and are read whatever
	// Admission says, outside its ceilings.
	Projects map[string]bool
	// Public proves a CircleCI or Buildkite project's source public, which
	// their tokens do not sign. Nil allows none of their reports to be public.
	Public publicrepo.Check
	// Pin holds a Buildkite pipeline to the one source that passes and reports
	// share. Nil refuses Buildkite reports.
	Pin func(ctx context.Context, tenant, source string) (bool, error)
}

// Enabled reports whether any provider is on.
func (p Providers) Enabled() bool {
	return len(p.GitLab) != 0 || p.CircleCI || p.Buildkite || p.Bitbucket || p.BitbucketClientID != ""
}

type jobVerifier interface {
	Verify(context.Context, string) (ciauth.Identity, error)
}

type providers struct {
	Providers
	verifier  jobVerifier
	store     ProjectStore
	gitlab    gitlabAPI
	bitbucket bitbucketAPI
}

// serves reports whether the route's provider and instance are on.
func (p *providers) serves(route projectRoute) bool {
	switch route.Provider {
	case ciauth.GitLab:
		return p.GitLab[route.Host] != ""
	case ciauth.CircleCI:
		return p.CircleCI
	case ciauth.Buildkite:
		return p.Buildkite
	case ciauth.Bitbucket:
		return p.Bitbucket
	}
	return false
}

// EnableProviders turns on the configured providers.
func (h *Handler) EnableProviders(cfg Providers, store ProjectStore) error {
	if !cfg.Enabled() {
		return nil
	}
	auth := ciauth.Config{Audience: JobsAudience, Buildkite: cfg.Buildkite, Bitbucket: cfg.Bitbucket}
	for host := range cfg.GitLab {
		auth.GitLab = append(auth.GitLab, "https://"+host)
	}
	if cfg.CircleCI {
		auth.CircleCI = &ciauth.CircleCIConfig{}
	}
	verifier, err := ciauth.New(auth, oidc.New(JobsAudience))
	if err != nil {
		return err
	}
	h.providers = &providers{Providers: cfg, verifier: verifier, store: store, gitlab: newGitLab(), bitbucket: newBitbucket(cfg.BitbucketClientID, cfg.BitbucketClientSecret)}
	return nil
}

func refuseReport(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Refusal string `json:"refusal"`
	}{reason})
}

// publishJob stores one job's cumulative totals. Identity comes from the
// token; the body supplies only what the token cannot.
func (h *Handler) publishJob(w http.ResponseWriter, r *http.Request) {
	p := h.providers
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		fail(w, 401)
		return
	}
	id, err := p.verifier.Verify(r.Context(), token)
	switch {
	case errors.Is(err, ciauth.ErrUntrusted) || (err == nil && !id.Trusted):
		refuseReport(w, 403, "untrusted")
		return
	case errors.Is(err, oidc.ErrInvalid):
		fail(w, 401)
		return
	case err != nil:
		fail(w, 503)
		return
	}
	if id.Provider == ciauth.GitHub {
		// GitHub history comes from the reporter workflow.
		refuseReport(w, 403, "provider")
		return
	}
	admitted, listed := h.admits(id.Tenant)
	if !admitted {
		refuseReport(w, 403, "tenant")
		return
	}
	if !h.permit("job:"+id.Tenant, 600) {
		fail(w, 429)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJobReport+1))
	if err != nil {
		fail(w, 400)
		return
	}
	rep, err := DecodeJob(raw)
	if err != nil || (rep.Facts != nil && id.Provider != ciauth.CircleCI && id.Provider != ciauth.Buildkite) {
		fail(w, 400)
		return
	}
	source := id.Source
	if id.Provider == ciauth.Buildkite {
		source, _ = ciauth.Source(rep.Source)
	} else if rep.Source != "" {
		fail(w, 400)
		return
	}
	if id.RunID == "" || id.JobID == "" {
		fail(w, 422)
		return
	}
	// Charged here, before anything asks a provider or writes a pin.
	if ok, err := h.reserve(r.Context(), id.Tenant, listed, len(raw)); err != nil {
		fail(w, 503)
		return
	} else if !ok {
		refuseReport(w, 429, "quota")
		return
	}
	// Reports are private unless asked. A public one needs GitLab's signed
	// visibility claim, or proof that anyone can read the source.
	visibility := "private"
	if id.Provider == ciauth.GitLab {
		visibility = id.Visibility
	} else if rep.Mode == "public" {
		public, err := p.publicSource(r.Context(), id, source)
		if err != nil {
			fail(w, 503)
			return
		}
		if public {
			visibility = "public"
		}
	}
	if !oneOf(visibility, "public", "private", "internal") || (rep.Mode == "public" && visibility != "public") {
		refuseReport(w, 403, "visibility")
		return
	}
	project := Project{Tenant: id.Tenant, Source: source, Mode: rep.Mode, Visibility: visibility}
	route, ok := h.sourceRoute(&project)
	if !ok {
		refuseReport(w, 403, "source")
		return
	}
	// A public report needs no reader to sign in at the source.
	if rep.Mode != "public" {
		if err := h.pinGitHubSource(r.Context(), &project); err != nil {
			if errors.Is(err, errGitHubTransient) || errors.Is(err, errGitHubQuota) {
				fail(w, 503)
			} else {
				refuseReport(w, 403, "source")
			}
			return
		}
	}
	// The pin is durable, so it comes after every other check of the source.
	if id.Provider == ciauth.Buildkite {
		if p.Pin == nil {
			refuseReport(w, 403, "source")
			return
		}
		pinned, err := p.Pin(r.Context(), id.Tenant, source)
		if err != nil {
			fail(w, 503)
			return
		}
		if !pinned {
			refuseReport(w, 403, "source")
			return
		}
	}
	project.IssuedAt = id.IssuedAt
	now := time.Now()
	record := JobRecord{
		Run: id.RunID, PipelineID: id.PipelineID, Job: id.JobID, Shard: rep.Shard, Seq: rep.Seq, SHA: id.SHA, Ref: id.Ref,
		Totals: rep.Totals, UpdatedAt: now.Unix(), RefKind: rep.RefKind, PR: rep.PR, Comparison: rep.Comparison,
		Commands: rep.Commands, Listed: rep.Commands != nil, Rate: rep.Rate, Facts: rep.Facts,
	}
	if rep.V == 2 {
		record.StartedAt = max(now.Add(-7*24*time.Hour).Unix(), min(rep.StartedAt, record.UpdatedAt))
	}
	if record.SHA == "" {
		record.SHA, record.Reported = rep.SHA, rep.SHA != ""
	}
	switch err := p.store.PublishJob(r.Context(), project, record); {
	case errors.Is(err, errSource):
		refuseReport(w, 403, "source")
	case err != nil:
		fail(w, 503)
	case h.Store.Count(r.Context(), jobCounted(id.Tenant, record)) != nil:
		// The job's next report carries the same counts, and more.
		fail(w, 503)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			URL string `json:"url"`
		}{reportsOrigin + route.path()})
	}
}

// publicSource proves that anyone can read a CircleCI, Buildkite or Bitbucket
// job's source. Buildkite signs no source, so it must also hold the signed
// commit. A Bitbucket token that calls its repository private is believed.
func (p *providers) publicSource(ctx context.Context, id ciauth.Identity, source string) (bool, error) {
	if p.Public == nil || source == "" || id.Visibility == "private" || (id.Provider == ciauth.Buildkite && id.SHA == "") {
		return false, nil
	}
	commit := ""
	if id.Provider == ciauth.Buildkite {
		commit = id.SHA
	}
	return p.Public(ctx, source, commit)
}

// sourceRoute names the report and checks that the readers of a private one
// can sign in at the source host. It sets the source ID that the tenant itself
// carries.
func (h *Handler) sourceRoute(project *Project) (projectRoute, bool) {
	p := h.providers
	parts := strings.Split(project.Tenant, ":")
	host, path, _ := strings.Cut(project.Source, "/")
	// Bitbucket signs IDs for its source, not a path to check.
	if parts[0] == string(ciauth.Bitbucket) {
		route := projectRoute{Provider: ciauth.Bitbucket, Org: parts[1], Project: parts[2]}
		return route, p.serves(route) && (project.Mode == "public" || p.BitbucketClientID != "")
	}
	// A page's data is served at /data.json, so no project may be named that.
	if slices.Contains(strings.Split(path, "/"), "data.json") {
		return projectRoute{}, false
	}
	if parts[0] == string(ciauth.GitLab) {
		project.SourceID = parts[len(parts)-1]
		route := projectRoute{Provider: ciauth.GitLab, Host: host, Path: path}
		return route, p.serves(route) && validProjectPath(path) && project.Tenant == "gitlab:"+host+":"+project.SourceID
	}
	route := projectRoute{Provider: ciauth.Provider(parts[0]), Org: parts[1], Project: parts[2]}
	if route.Provider == ciauth.CircleCI {
		route.Source = project.Source
	}
	if host == "github.com" {
		_, err := identity.RepositoryProject(path)
		return route, err == nil
	}
	signsIn := p.GitLab[host] != "" || (host == "bitbucket.org" && p.BitbucketClientID != "")
	return route, (project.Mode == "public" || signsIn) && validProjectPath(path)
}

// pinGitHubSource records a GitHub source repository's ID at publication.
// Reader tokens reach only installed accounts, so an uninstalled one is
// refused. Other hosts' IDs are pinned at the first authorized read.
func (h *Handler) pinGitHubSource(ctx context.Context, project *Project) error {
	path, github := strings.CutPrefix(project.Source, "github.com/")
	if !github || strings.HasPrefix(project.Tenant, "gitlab:") {
		return nil
	}
	old, err := h.providers.store.Project(ctx, project.Tenant)
	if err == nil && old.Source == project.Source && old.SourceID != "" {
		project.SourceID = old.SourceID
		return nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return errGitHubTransient
	}
	if h.sources == nil {
		return errDenied
	}
	id, err := h.sources.SourceRepository(ctx, path)
	if err != nil {
		return err
	}
	project.SourceID = strconv.FormatInt(id, 10)
	return nil
}
