package hosted

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
)

// Run after the ordinary project access check, on the selected page only.
// A reader token never enriches public data. In particular the source-host
// token of a CircleCI or Buildkite reader is not a CI credential.
// Return a human-readable source only if the provider confirmed both IDs.
func (h *Handler) enrichProject(ctx context.Context, r *http.Request, route projectRoute, project Project, rows []projectRow, detail bool) string {
	if len(rows) == 0 || (route.Provider != ciauth.GitLab && route.Provider != ciauth.Bitbucket) {
		return ""
	}
	var token string
	if project.Mode == "private" {
		s, err := h.Sessions.read(r, "session")
		if err != nil || s.Provider != string(route.Provider) || s.Host != route.Host || s.Token == "" {
			return ""
		}
		token = s.Token
	}
	if !h.permit("pipeline-facts:"+project.Tenant, 60) {
		return ""
	}
	// Optional metadata must not hold up the report if a provider is slow.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	switch route.Provider {
	case ciauth.GitLab:
		id, err := strconv.ParseInt(project.SourceID, 10, 64)
		if err == nil && id > 0 {
			h.providers.gitlab.PipelineFacts(ctx, route.Host, token, id, rows, detail)
		}
	case ciauth.Bitbucket:
		return h.providers.bitbucket.PipelineFacts(ctx, token, route, rows, detail)
	}
	return ""
}

// Each provider can report a run outcome even if the jobs request fails.
// An incomplete set of jobs can never establish total runner time.
const jobPageLimit = 3

func (j *jobFacts) observe(outcome string, ms *int64) {
	j.Total++
	switch outcome {
	case "skipped":
		j.NotRun++
		return
	case "action_required", "running":
		j.Pending++
	case "failure", "timed_out":
		j.Failed++
	case "other":
		j.Truncated = true
	}
	if ms == nil || *ms < 0 || *ms > maxMilliseconds || j.RunnerMS == nil || *j.RunnerMS > maxMilliseconds-*ms {
		j.RunnerMS = nil
	} else {
		*j.RunnerMS += *ms
	}
}

func (j *jobFacts) finish(complete bool) *jobFacts {
	if !complete && j.Total == 0 {
		return nil
	}
	j.Truncated = j.Truncated || !complete
	if j.Truncated || j.Pending > 0 {
		j.RunnerMS = nil
	}
	return j
}

// GitLab's ID is project-scoped here. A SHA from a different pipeline is
// never used to fill in a missing status just because the branch matches.
type gitlabPipeline struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"project_id"`
	SHA       string `json:"sha"`
	Status    string `json:"status"`
	Name      string `json:"name"`
}

func gitlabOutcome(status string) string {
	switch status {
	case "success", "skipped":
		return status
	case "canceled":
		return "cancelled"
	case "manual":
		return "action_required"
	case "failed":
		return "failure"
	case "created", "waiting_for_resource", "preparing", "waiting_for_callback", "pending", "running", "canceling", "scheduled":
		return "running"
	}
	return "other"
}

func (p *gitlabPipeline) apply(row *projectRow, id int64) bool {
	return p.ProjectID == id && p.ID > 0 && strconv.FormatInt(p.ID, 10) == row.Key &&
		applyGitLabFacts(row, p.SHA, p.Status, p.Name)
}

func applyGitLabFacts(row *projectRow, sha, status, name string) bool {
	if (row.Commit != nil && sha != *row.Commit) || status == "" {
		return false
	}
	row.Facts = &runFacts{Conclusion: gitlabOutcome(strings.ToLower(status))}
	if name != "" && len(name) <= 255 && !strings.ContainsAny(name, "\r\n\x00") {
		row.Workflow = &name
	}
	return true
}

func (g *gitlabClient) PipelineFacts(ctx context.Context, host, token string, id int64, rows []projectRow, detail bool) {
	base := "/projects/" + strconv.FormatInt(id, 10) + "/pipelines"
	if detail {
		row := &rows[0]
		n, err := strconv.ParseInt(row.Key, 10, 64)
		if err != nil || n <= 0 {
			return
		}
		var p gitlabPipeline
		path := base + "/" + strconv.FormatInt(n, 10)
		if g.get(ctx, host, token, path, &p) == nil && p.apply(row, id) {
			row.Facts.Jobs = g.pipelineJobs(ctx, host, token, path, p)
		}
		return
	}
	// One list request, not one per row. On an older page ask for the window
	// around its most recent report. Runs not in the response stay unknown.
	var newest int64
	for i := range rows {
		newest = max(newest, rows[i].Run.UpdatedAt)
	}
	path := base + "?per_page=100"
	if until := time.Unix(newest, 0).UTC().Add(24 * time.Hour); until.Before(time.Now()) {
		path += "&updated_before=" + url.QueryEscape(until.Format(time.RFC3339))
	}
	var list []gitlabPipeline
	if g.get(ctx, host, token, path, &list) != nil {
		return
	}
	for i := range rows {
		for k := range list {
			if list[k].ID == rows[i].Run.ID && list[k].apply(&rows[i], id) {
				break
			}
		}
	}
}

func (g *gitlabClient) pipelineJobs(ctx context.Context, host, token, path string, p gitlabPipeline) *jobFacts {
	j := jobFacts{RunnerMS: new(int64)}
	seen := make(map[int64]bool)
	for page := 1; page <= jobPageLimit; page++ {
		var jobs []struct {
			ID       int64          `json:"id"`
			Status   string         `json:"status"`
			Duration *float64       `json:"duration"`
			Pipeline gitlabPipeline `json:"pipeline"`
		}
		u := path + "/jobs?include_retried=true&per_page=100&page=" + strconv.Itoa(page)
		if g.get(ctx, host, token, u, &jobs) != nil || jobs == nil || len(jobs) > 100 {
			return j.finish(false)
		}
		for _, job := range jobs {
			if job.ID <= 0 || seen[job.ID] || job.Pipeline.ID != p.ID || job.Pipeline.ProjectID != p.ProjectID {
				return j.finish(false)
			}
			seen[job.ID] = true
			var ms *int64
			if job.Duration != nil && *job.Duration >= 0 && *job.Duration <= float64(maxMilliseconds)/1000 {
				duration := int64(math.Round(*job.Duration * 1000))
				ms = &duration
			}
			j.observe(gitlabOutcome(job.Status), ms)
		}
		if len(jobs) < 100 {
			return j.finish(true)
		}
	}
	return j.finish(false)
}

type bitbucketState struct {
	Name   string `json:"name"`
	Result struct {
		Name string `json:"name"`
	} `json:"result"`
}

func (s bitbucketState) outcome() string {
	name := s.Name
	if name == "COMPLETED" {
		name = s.Result.Name
	}
	switch name {
	case "SUCCESSFUL":
		return "success"
	case "FAILED", "ERROR":
		return "failure"
	case "STOPPED":
		return "cancelled"
	case "SKIPPED":
		return "skipped"
	case "PAUSED", "HALTED":
		return "action_required"
	case "PENDING", "IN_PROGRESS", "RUNNING":
		return "running"
	}
	return "other"
}

type bitbucketPipeline struct {
	UUID   string         `json:"uuid"`
	Number int64          `json:"build_number"`
	Run    int64          `json:"run_number"`
	State  bitbucketState `json:"state"`
	Target struct {
		Commit struct {
			Hash string `json:"hash"`
		} `json:"commit"`
	} `json:"target"`
	Repository bitbucketRepository `json:"repository"`
}

func (p *bitbucketPipeline) source(route projectRoute) string {
	repo := &p.Repository
	if !strings.EqualFold(repo.UUID, "{"+route.Project+"}") || !strings.EqualFold(repo.Workspace.UUID, "{"+route.Org+"}") ||
		!validProjectPath(repo.FullName) || strings.Count(repo.FullName, "/") != 1 {
		return ""
	}
	return "bitbucket.org/" + repo.FullName
}

func (p bitbucketPipeline) matches(row *projectRow) bool {
	key := row.pipelineID
	if key == "" {
		key = row.Key
	}
	return strings.EqualFold(p.UUID, "{"+key+"}") && p.State.Name != "" &&
		(row.Commit == nil || p.Target.Commit.Hash == *row.Commit)
}

func (p *bitbucketPipeline) apply(row *projectRow, jobs *jobFacts, source string) {
	row.Facts = &runFacts{Conclusion: p.State.outcome(), Jobs: jobs}
	if p.Number > 0 && source != "" {
		link := "https://" + source + "/pipelines/results/" + strconv.FormatInt(p.Number, 10)
		row.URL = &link
	}
}

// Only request the fields that can reach the dashboard. In particular, a
// Pipeline or Step may otherwise include variables and script commands.
func (b *bitbucketClient) PipelineFacts(ctx context.Context, token string, route projectRoute, rows []projectRow, detail bool) string {
	base := "/repositories/" + url.PathEscape("{"+route.Org+"}") + "/" + url.PathEscape("{"+route.Project+"}") + "/pipelines/"
	const fields = "uuid,build_number,run_number,state.name,state.result.name,target.commit.hash,repository.full_name,repository.uuid,repository.workspace.uuid"
	pages := jobPageLimit
	if detail && rows[0].pipelineID != "" {
		row := &rows[0]
		if !uuidPattern.MatchString(row.pipelineID) {
			return ""
		}
		path := base + url.PathEscape("{"+row.pipelineID+"}")
		var p bitbucketPipeline
		if b.read(ctx, token, path+"?fields="+fields, &p) != nil || !p.matches(row) {
			return ""
		}
		source := p.source(route)
		jobs, matched := b.pipelineSteps(ctx, token, path+"/steps/", row.stepID, &pages)
		// Bitbucket serves the latest run. A retry must not silently
		// transfer its result to a previous run of that pipeline.
		if p.Run == 1 || matched {
			p.apply(row, jobs, source)
		}
		return source
	}
	var list struct {
		Values []bitbucketPipeline `json:"values"`
	}
	u := base + "?sort=-created_on&pagelen=100&fields=values." + strings.ReplaceAll(fields, ",", ",values.")
	if b.read(ctx, token, u, &list) != nil || len(list.Values) == 0 {
		return ""
	}
	source := list.Values[0].source(route)
	for i := range rows {
		row := &rows[i]
		for k := range list.Values {
			p := &list.Values[k]
			if !detail {
				if p.Run == 1 && p.matches(row) {
					p.apply(row, nil, source)
					break
				}
				continue
			}
			// Older records have only a signed run and step UUID. A
			// commit can have many builds: use it only to narrow the
			// candidates and require the actual step on a detail read.
			if row.Commit == nil || p.Target.Commit.Hash != *row.Commit || !uuidPattern.MatchString(row.stepID) ||
				!uuidPattern.MatchString(strings.Trim(p.UUID, "{}")) || pages == 0 {
				continue
			}
			jobs, matched := b.pipelineSteps(ctx, token, base+url.PathEscape(p.UUID)+"/steps/", row.stepID, &pages)
			if matched {
				p.apply(row, jobs, source)
				break
			}
		}
	}
	return source
}

func (b *bitbucketClient) pipelineSteps(ctx context.Context, token, path, stepID string, pages *int) (*jobFacts, bool) {
	j := jobFacts{RunnerMS: new(int64)}
	seen := make(map[string]bool)
	matched := false
	query := "?pagelen=100&fields=next,values.uuid,values.state.name,values.state.result.name,values.started_on,values.completed_on"
	for *pages > 0 {
		*pages--
		var steps struct {
			Next   string `json:"next"`
			Values []struct {
				UUID      string         `json:"uuid"`
				State     bitbucketState `json:"state"`
				Started   *time.Time     `json:"started_on"`
				Completed *time.Time     `json:"completed_on"`
			} `json:"values"`
		}
		if b.read(ctx, token, path+query, &steps) != nil || steps.Values == nil || len(steps.Values) > 100 {
			return j.finish(false), matched
		}
		for _, step := range steps.Values {
			if step.UUID == "" || seen[step.UUID] {
				return j.finish(false), matched
			}
			seen[step.UUID] = true
			matched = matched || strings.EqualFold(step.UUID, "{"+stepID+"}")
			var ms *int64
			if step.Started != nil && step.Completed != nil && !step.Completed.Before(*step.Started) {
				duration := step.Completed.Sub(*step.Started).Milliseconds()
				ms = &duration
			}
			j.observe(step.State.outcome(), ms)
		}
		if steps.Next == "" {
			return j.finish(true), matched
		}
		// A cursor may change the query, never the origin or resource.
		next, err := url.Parse(steps.Next)
		if err != nil || next.RawQuery == "" || !sameResource(b.api+path, next) {
			return j.finish(false), matched
		}
		query = "?" + next.RawQuery
	}
	return j.finish(false), matched
}

func sameResource(raw string, next *url.URL) bool {
	base, err := url.Parse(raw)
	return err == nil && next.User == nil && next.Scheme == base.Scheme && next.Host == base.Host && next.Path == base.Path
}
