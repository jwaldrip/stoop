package hosted

import (
	"encoding/json"
	"errors"
	"strconv"
)

// The summary, filters and command rows are the same ones GitHub uses. A
// provider supplies the real links and run key (which need not be numeric).
// An absent link, commit or API observation must stay absent on the page.
type providerView struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Run     string  `json:"run"`
	Change  string  `json:"change"`
	Mark    string  `json:"mark"`
	Path    string  `json:"path"`
	SignIn  string  `json:"sign_in"`
	Home    *string `json:"home"`
	Changes *string `json:"changes"`
	Commits *string `json:"commits"`
}

type projectReport struct {
	Schema    string        `json:"schema"`
	Repo      string        `json:"repo"`
	Mode      string        `json:"mode"`
	Provider  providerView  `json:"provider"`
	Rows      []projectRow  `json:"rows"`
	Page      int           `json:"page"`
	Pages     int           `json:"pages"`
	Offset    *int          `json:"offset,omitempty"`
	Query     reportQuery   `json:"query"`
	Summary   reportSummary `json:"summary"`
	Unlabeled int           `json:"unlabeled"`
}

type projectRunPage struct {
	Schema   string       `json:"schema"`
	Repo     string       `json:"repo"`
	Mode     string       `json:"mode"`
	Provider providerView `json:"provider"`
	Rows     []projectRow `json:"rows"`
	Next     *string      `json:"next"`
}

type projectRow struct {
	RunRecord
	Branch         *string   `json:"branch"`
	Workflow       *string   `json:"workflow"`
	Key            string    `json:"key"`
	URL            *string   `json:"url"`
	Commit         *string   `json:"commit"`
	CommitReported bool      `json:"commit_reported"`
	Detail         string    `json:"detail"`
	Facts          *runFacts `json:"facts"`
	Snapshot       bool      `json:"snapshot"`
	Shared         int64     `json:"shared"`
	NetMS          int64     `json:"net_ms"`

	// Signed Bitbucket identifiers for API matching, not report fields.
	pipelineID string
	stepID     string
}

// Keep the rollup's numeric sort key and GitHub-only defaults internal.
// The provider's actual ID is always in key, even for a UUID or a number
// too large for the JSON consumer to represent exactly.
func (row projectRow) MarshalJSON() ([]byte, error) {
	type fields projectRow
	type identity struct {
		*Run
		ID         *int64  `json:"id"`
		Attempt    *int64  `json:"attempt"`
		WorkflowID *int64  `json:"workflow_id"`
		HeadSHA    *string `json:"head_sha"`
	}
	run := identity{Run: &row.Run, HeadSHA: row.Commit}
	if row.Key == strconv.FormatInt(row.Run.ID, 10) {
		run.ID = &row.Run.ID
	}
	return json.Marshal(struct {
		*fields
		Run identity `json:"run"`
	}{(*fields)(&row), run})
}

// Provider observations cover the pipeline, not just jobs that ran Stoop.
// Never include them in measured command savings or planner omissions. A
// snapshot taken inside a running job is not a final provider result.
type runFacts struct {
	Conclusion string    `json:"conclusion" firestore:"conclusion"`
	Jobs       *jobFacts `json:"jobs" firestore:"jobs"`
}

type jobFacts struct {
	Total     int64  `json:"total" firestore:"total"`
	NotRun    int64  `json:"not_run" firestore:"not_run"`
	Pending   int64  `json:"pending" firestore:"pending"`
	Failed    int64  `json:"failed" firestore:"failed"`
	RunnerMS  *int64 `json:"runner_ms" firestore:"runner_ms"`
	Truncated bool   `json:"truncated" firestore:"truncated"`
}

func validateJobFacts(f *runFacts) error {
	if f == nil {
		return nil
	}
	if !oneOf(f.Conclusion, "success", "failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", "startup_failure", "running", "other") {
		return errors.New("invalid pipeline outcome")
	}
	if j := f.Jobs; j != nil {
		if !bounded(j.Total, maxCount) || !bounded(j.NotRun, j.Total) || !bounded(j.Pending, j.Total) ||
			!bounded(j.Failed, j.Total) || j.NotRun+j.Pending+j.Failed > j.Total ||
			(j.RunnerMS != nil && !bounded(*j.RunnerMS, maxMilliseconds)) {
			return errors.New("invalid pipeline coverage")
		}
	}
	return nil
}

func validateProjectRow(row *projectRow) error {
	if row.Key == "" || !oneOf(row.Detail, "none", "all", "some", "page") ||
		!bounded(row.Shared, row.Totals.Skipped) || !bounded(row.NetMS, maxMilliseconds) ||
		(row.Commit != nil && !sha40.MatchString(*row.Commit)) ||
		(row.Snapshot && (row.Facts == nil || row.Mode != "private")) ||
		row.Cost == nil || row.Cost.Rates != "job-rates/1" {
		return errors.New("invalid project row")
	}
	if err := validateJobFacts(row.Facts); err != nil {
		return err
	}
	_, err := validateRunRecord(row.RunRecord, true)
	return err
}
