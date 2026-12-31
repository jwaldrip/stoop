package hosted

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
	"github.com/jwaldrip/stoop/collector/internal/identity"
)

const (
	projectDetailJobs     = 500
	projectDetailCommands = 1024
	unknownProjectSHA     = "0000000000000000000000000000000000000000"
)

// projectData is reached only after the live reader or public-source check.
// Neither a run lookup nor a query error may identify a private project.
func (h *Handler) projectData(r *http.Request, route projectRoute, project Project, public *publicGitLabReport) (any, error) {
	ctx := r.Context()
	detail := route.Run != ""
	var query reportQuery
	if !detail {
		params, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return nil, errReportQuery
		}
		if route.JSON && !params.Has("view") {
			return h.legacyProject(ctx, project)
		}
		query, err = pageQuery(r, params, route.JSON)
		if err != nil || query.Workflow != "all" {
			return nil, errReportQuery
		}
		// A job rate is the publisher's rate, never a GitHub overage rate.
		query.Project, query.Overage = true, false
	}
	jobs, _, err := h.jobs(ctx, project, false)
	if err != nil {
		return nil, err
	}
	groups := make(map[string][]*JobRecord)
	for i := range jobs {
		job := &jobs[i]
		if !detail || job.Run == route.Run {
			groups[job.Run] = append(groups[job.Run], job)
		}
	}
	if detail && len(groups) == 0 {
		return nil, ErrNotFound
	}
	rows := make([]projectRow, 0, len(groups))
	for _, group := range groups {
		row := foldProjectRun(group, project.Mode)
		if err := validateProjectRow(&row); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	provider := h.projectProvider(route, project)
	view := projectReport{Schema: "stoop.project.history/2", Repo: project.Source, Mode: project.Mode, Provider: provider, Query: query}
	if !detail {
		view.Summary, rows, view.Page, view.Pages = summarizeRows(rows, nil, query, time.Now(), func(row *projectRow) (*RunRecord, *projectRow) {
			return &row.RunRecord, row
		})
	}
	if err := h.hydrateProject(ctx, project, rows, groups, detail); err != nil {
		return nil, err
	}
	for i := range rows {
		row := &rows[i]
		switch {
		case route.Provider == ciauth.GitLab && provider.Home != nil && runNumber.MatchString(row.Key):
			row.URL = new(*provider.Home + "/-/pipelines/" + row.Key)
		case route.Provider == ciauth.CircleCI && uuidPattern.MatchString(row.Key):
			row.URL = new("https://app.circleci.com/pipelines/workflows/" + row.Key)
		case route.Provider == ciauth.Bitbucket:
			// A signed pipeline run UUID need not be the REST pipeline UUID.
			// Older reports can still be matched by their signed step.
			row.stepID = groups[row.Key][0].Job
			for _, job := range groups[row.Key] {
				if job.PipelineID != "" {
					row.pipelineID, row.stepID = job.PipelineID, job.Job
					break
				}
			}
		}
	}
	if public != nil {
		public.apply(rows)
	} else if source := h.enrichProject(ctx, r, route, project, rows, detail); source != "" && project.Mode == "public" {
		// Display only: the stored source and access checks keep using the
		// signed UUIDs, even if the Bitbucket workspace or repository moves.
		project.Source = source
		provider = h.projectProvider(route, project)
		view.Repo, view.Provider = source, provider
	}
	if detail {
		return projectRunPage{Schema: "stoop.project.run/1", Repo: project.Source, Mode: project.Mode, Provider: provider, Rows: rows}, nil
	}
	view.Rows = rows
	return view, nil
}

func (h *Handler) projectProvider(route projectRoute, project Project) providerView {
	p := providerView{ID: string(route.Provider), Path: route.basePath(), Change: "pull request", Mark: "#"}
	switch route.Provider {
	case ciauth.GitLab:
		p.Name, p.Run = "GitLab", "pipeline"
	case ciauth.CircleCI:
		p.Name, p.Run = "CircleCI", "workflow"
	case ciauth.Buildkite:
		p.Name, p.Run = "Buildkite", "build"
	case ciauth.Bitbucket:
		p.Name, p.Run = "Bitbucket Pipelines", "pipeline"
	}
	// Source links and sign-in belong to the code host, not necessarily to
	// the CI provider. A Bitbucket UUID pair alone gives no web slug.
	host, path, _ := strings.Cut(project.Source, "/")
	home := "https://" + project.Source
	back := "return=" + url.QueryEscape(route.path())
	switch {
	case host == "github.com":
		if _, err := identity.RepositoryProject(path); err == nil {
			p.Home, p.Changes, p.Commits = &home, new(home+"/pull/"), new(home+"/commit/")
		}
		if project.Mode == "private" {
			p.SignIn = "/auth/login?" + back
		}
	case host == "bitbucket.org":
		if validProjectPath(path) {
			p.Home, p.Changes, p.Commits = &home, new(home+"/pull-requests/"), new(home+"/commits/")
		}
		if project.Mode == "private" && h.providers.BitbucketClientID != "" {
			p.SignIn = "/auth/bitbucket/login?" + back
		}
	case host == "gitlab.com" || h.providers.GitLab[host] != "":
		p.Change, p.Mark = "merge request", "!"
		if hostPattern.MatchString(host) && validProjectPath(path) {
			p.Home, p.Changes, p.Commits = &home, new(home+"/-/merge_requests/"), new(home+"/-/commit/")
		}
		if project.Mode == "private" && h.providers.GitLab[host] != "" {
			p.SignIn = "/auth/gitlab/login?host=" + url.QueryEscape(host) + "&" + back
		}
	}
	return p
}

// Run.ID is only a numeric sort key. URLs, comparisons and searches all
// retain the original key, including UUIDs and numbers too large for JS.
func projectRunID(key string) int64 {
	if id, err := strconv.ParseInt(key, 10, 64); err == nil && id > 0 && id <= maxSafeInteger {
		return id
	}
	digest := sha256.Sum256([]byte(key))
	return int64(binary.BigEndian.Uint64(digest[:])>>12) + 1
}

func (s reportSearch) matchesProject(p *projectRow) bool {
	if s.text == "" || s.text == p.Key || s.id != 0 && p.Run.PRNumber != nil && *p.Run.PRNumber == s.id {
		return true
	}
	if len(s.text) >= 4 && ((len(p.Key) == 36 && strings.HasPrefix(p.Key, s.text)) ||
		(p.Commit != nil && strings.HasPrefix(*p.Commit, s.text))) {
		return true
	}
	return p.Branch != nil && strings.Contains(strings.ToLower(*p.Branch), s.text)
}

// Rows supplies the latest cumulative report per signed job and shard, newest
// first. Count a parallel job once, but add the work of every shard. Keep the
// job-reported net estimate separate from the sum of matched timing pairs.
func foldProjectRun(jobs []*JobRecord, mode string) projectRow {
	first := jobs[0]
	row := projectRow{Key: first.Run, Detail: "none"}
	row.V, row.Mode = 2, mode
	row.Run = Run{
		ID: projectRunID(first.Run), Attempt: 1, WorkflowID: 1,
		Event: "other", Conclusion: "other", HeadSHA: unknownProjectSHA,
		StartedAt: first.UpdatedAt, UpdatedAt: first.UpdatedAt,
	}
	row.Cost = &Cost{Rates: "job-rates/1"}
	row.Breakdown = &Breakdown{}
	byJob := make(map[string]JobTotals)
	var legacy int64
	for _, j := range jobs {
		start := j.StartedAt
		if j.Comparison == nil {
			start = j.UpdatedAt
		}
		row.Run.StartedAt = min(row.Run.StartedAt, start)
		row.Run.UpdatedAt = max(row.Run.UpdatedAt, j.UpdatedAt)
		if row.Branch == nil && j.Ref != "" {
			row.Branch = &j.Ref
		}
		if row.Run.RefKind == "" && j.RefKind != "" {
			row.Run.RefKind, row.Run.PRNumber = j.RefKind, j.PR
		}
		if (row.Commit == nil || row.CommitReported && !j.Reported) && j.SHA != unknownProjectSHA && sha40.MatchString(j.SHA) {
			row.Commit, row.CommitReported, row.Run.HeadSHA = &j.SHA, j.Reported, j.SHA
		}
		if row.Facts == nil && j.Facts != nil {
			row.Facts, row.Snapshot = j.Facts, true
		}
		t := byJob[j.Job]
		t.add(j.Totals)
		byJob[j.Job] = t
		c := j.Comparison
		if c == nil {
			legacy += j.Totals.Commands
			continue
		}
		if row.Comparison == nil {
			row.Comparison = &Comparison{}
		}
		row.Comparison.WithoutMS += c.WithoutMS
		row.Comparison.WithMS += c.WithMS
		row.Comparison.Matched += c.Matched
		row.Comparison.Unmatched += c.Unmatched
		saved := c.WithoutMS - c.WithMS
		if j.Rate == nil {
			row.Cost.UnpricedMS += saved
		} else {
			row.Cost.PricedMS += saved
			// Divide before multiplying to keep even the largest allowed
			// duration and rate in int64. Round down once per report.
			row.Cost.USDMicros += (saved/60000)*(*j.Rate) + (saved%60000)*(*j.Rate)/60000
		}
	}
	if row.Run.RefKind == "" {
		row.Run.RefKind = "other"
		if row.Branch != nil {
			switch {
			case strings.HasPrefix(*row.Branch, "refs/heads/"):
				row.Run.RefKind = "branch"
			case strings.HasPrefix(*row.Branch, "refs/tags/"):
				row.Run.RefKind = "tag"
			}
		}
	}
	if c := row.Comparison; c != nil {
		c.Unmatched += legacy
		row.Savings.Unknown = c.Unmatched
		row.Savings.RealizedMS = c.WithoutMS - c.WithMS
		row.Savings.PostLaunchMS = row.Savings.RealizedMS
	}
	t, outcomes := &row.Totals, &row.Breakdown.Jobs
	t.Jobs, t.Tracked = int64(len(byJob)), int64(len(byJob))
	for _, job := range byJob {
		t.Commands += job.Commands
		t.Skipped += job.Skipped
		t.ExitedEarly += job.ExitedEarly
		t.Ran += job.Commands - job.Skipped - job.ExitedEarly
		t.Failed += job.Failed
		t.LookupMS += job.LookupMS
		t.CommandMS += job.CommandMS
		row.Shared += job.SkippedShared
		row.NetMS += job.SavedMS
		switch {
		case job.Commands == 0 || job.Failed > 0:
			outcomes.Other++
		case job.Skipped == job.Commands:
			outcomes.Stooped++
		case job.Skipped == 0 && job.ExitedEarly == 0:
			outcomes.Full++
		default:
			outcomes.Mixed++
		}
	}
	return row
}

// Load just the visible jobs in a single batch. A list row that does not fit
// links to its own page. There, show the available prefix and label it partial.
func (h *Handler) hydrateProject(ctx context.Context, project Project, rows []projectRow, groups map[string][]*JobRecord, detail bool) error {
	listed := h.providers.Projects[project.Tenant]
	limit := projectDetailJobs
	if !listed {
		limit = unlistedRows
	}
	var ids []string
	for i := range rows {
		row := &rows[i]
		start, commands := len(ids), int64(0)
		for _, job := range groups[row.Key] {
			if !job.Listed || job.Totals.Commands == 0 {
				continue
			}
			commands += min(job.Totals.Commands, maxJobCommands)
			if !detail && (len(ids) == limit || commands > projectDetailCommands) {
				ids = ids[:start]
				row.Detail = "page"
				break
			}
			ids = append(ids, job.ID)
			if detail && (len(ids) == limit || commands >= projectDetailCommands) {
				break
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if !listed && !h.permit("unlisted-scans", unlistedScans) {
		return errBusy
	}
	batch, err := h.providers.store.Detail(ctx, project, ids)
	if err != nil {
		return err
	}
	for i := range rows {
		row := &rows[i]
		if row.Detail == "page" {
			continue
		}
		for _, j := range groups[row.Key] {
			// A newer cumulative publish may already have appended commands.
			// Only show entries covered by the summary we read.
			commands := batch[j.ID]
			n := min(int64(len(commands)), j.Totals.Commands, int64(projectDetailCommands-len(row.Commands)))
			row.Commands = append(row.Commands, commands[:n]...)
			if len(row.Commands) == projectDetailCommands {
				break
			}
		}
		if len(row.Commands) > 0 {
			row.Detail = "all"
			if int64(len(row.Commands)) < row.Totals.Commands {
				row.Detail = "some"
				row.Truncated = len(row.Commands) == projectDetailCommands
			}
		}
	}
	return nil
}
