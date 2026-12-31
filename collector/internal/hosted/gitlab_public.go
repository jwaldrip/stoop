package hosted

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// GitLab.com limits anonymous requests across all readers of a service.
// Verify the project on every view, asking for the page's optional pipeline
// data in the same request. Never reuse an earlier visibility decision.
// https://docs.gitlab.com/api/graphql/#authorization
func (g *gitlabClient) PublicReport(ctx context.Context, id, path, run string, includeFacts bool) (*publicGitLabReport, error) {
	const fields = `id sha status name`
	const jobs = `{nodes{id status duration} pageInfo{hasNextPage}}`
	query := `query StoopReport {project(fullPath:` + strconv.Quote(path) + `){id fullPath visibility `
	if includeFacts {
		switch {
		case run == "":
			query += `pipelines(first:100){nodes{` + fields + `}}`
		case runNumber.MatchString(run):
			query += `pipeline(id:"gid://gitlab/Ci::Pipeline/` + run + `"){` + fields +
				` jobs(first:100,retried:false)` + jobs + ` retries:jobs(first:100,retried:true)` + jobs + `}`
		}
	}
	endpoint := g.origin("gitlab.com") + "/api/graphql?query=" + url.QueryEscape(query+"}}")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errGitHubTransient
	}
	var answer struct {
		Data   struct{ Project json.RawMessage }
		Errors []json.RawMessage
	}
	if g.call(req, &answer) != nil || len(answer.Data.Project) == 0 {
		return nil, errGitHubTransient
	}
	// A null resource is GitLab's answer for a missing or unauthorized
	// project. A failed request is not a reason to erase a public report.
	if string(answer.Data.Project) == "null" && len(answer.Errors) == 0 {
		return nil, errDenied
	}
	var identity struct{ ID, FullPath, Visibility string }
	if json.Unmarshal(answer.Data.Project, &identity) != nil || identity.ID == "" || identity.FullPath == "" || identity.Visibility == "" {
		return nil, errGitHubTransient
	}
	if identity.ID != "gid://gitlab/Project/"+id || identity.Visibility != "public" || !strings.EqualFold(identity.FullPath, path) {
		return nil, errDenied
	}
	// A permission or decoding failure on the optional fields doesn't
	// invalidate the independently confirmed identity above.
	var view publicGitLabReport
	if len(answer.Errors) != 0 || json.Unmarshal(answer.Data.Project, &view) != nil {
		return &publicGitLabReport{}, nil
	}
	return &view, nil
}

type publicGitLabReport struct {
	Pipelines struct{ Nodes []publicPipeline }
	Pipeline  *publicPipeline
}

type publicPipeline struct {
	ID, SHA, Status, Name string
	Jobs, Retries         *publicJobs
}

type publicJobs struct {
	Nodes []struct {
		ID, Status string
		Duration   *int64 // Seconds, not milliseconds.
	}
	PageInfo struct{ HasNextPage *bool }
}

func (v *publicGitLabReport) apply(rows []projectRow) {
	for i := range rows {
		row := &rows[i]
		if v.Pipeline != nil {
			if v.Pipeline.apply(row) {
				row.Facts.Jobs = v.Pipeline.jobs()
			}
			continue
		}
		for k := range v.Pipelines.Nodes {
			if v.Pipelines.Nodes[k].apply(row) {
				break
			}
		}
	}
}

func (p *publicPipeline) apply(row *projectRow) bool {
	return p.ID == "gid://gitlab/Ci::Pipeline/"+row.Key && applyGitLabFacts(row, p.SHA, p.Status, p.Name)
}

func (p *publicPipeline) jobs() *jobFacts {
	j := jobFacts{RunnerMS: new(int64)}
	seen := make(map[string]bool)
	for _, page := range []*publicJobs{p.Jobs, p.Retries} {
		if page == nil || page.Nodes == nil {
			return j.finish(false)
		}
		if page.PageInfo.HasNextPage == nil || *page.PageInfo.HasNextPage {
			j.Truncated = true
		}
		for _, job := range page.Nodes {
			if job.ID == "" || seen[job.ID] {
				return j.finish(false)
			}
			seen[job.ID] = true
			var ms *int64
			if job.Duration != nil && bounded(*job.Duration, maxMilliseconds/1000) {
				duration := *job.Duration * 1000
				ms = &duration
			}
			j.observe(gitlabOutcome(strings.ToLower(job.Status)), ms)
		}
	}
	return j.finish(true)
}
