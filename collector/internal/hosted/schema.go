package hosted

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
)

// RunRecord is the closed, sanitized hosted-run wire format.
type RunRecord struct {
	V             int64          `json:"v" firestore:"v"`
	Mode          string         `json:"mode" firestore:"mode"`
	Run           Run            `json:"run" firestore:"run"`
	Totals        Totals         `json:"totals" firestore:"totals"`
	Savings       Savings        `json:"savings" firestore:"savings"`
	Commands      []Command      `json:"commands" firestore:"commands"`
	Truncated     bool           `json:"truncated" firestore:"truncated"`
	Cost          *Cost          `json:"cost,omitempty" firestore:"cost,omitempty"`
	Comparison    *Comparison    `json:"comparison,omitempty" firestore:"comparison,omitempty"`
	Breakdown     *Breakdown     `json:"breakdown,omitempty" firestore:"breakdown,omitempty"`
	BadgeSnapshot *BadgeSnapshot `json:"badge_snapshot,omitempty" firestore:"badge_snapshot,omitempty"`
}

// Breakdown is absent when the publisher did not record job outcomes.
type Breakdown struct {
	Jobs    JobOutcomes `json:"jobs" firestore:"jobs"`
	Classes []RateClass `json:"classes,omitempty" firestore:"classes,omitempty"`
}

type JobOutcomes struct {
	Full        int64 `json:"full" firestore:"full"`
	Stooped     int64 `json:"stooped" firestore:"stooped"`
	Mixed       int64 `json:"mixed" firestore:"mixed"`
	NotLaunched int64 `json:"not_launched" firestore:"not_launched"`
	Other       int64 `json:"other" firestore:"other"`
}

type RateClass struct {
	Class              string `json:"class" firestore:"class"`
	USDMicrosPerMinute int64  `json:"usd_micros_per_minute" firestore:"usd_micros_per_minute"`
	RealizedMS         int64  `json:"realized_ms" firestore:"realized_ms"`
	USDMicros          int64  `json:"usd_micros" firestore:"usd_micros"`
}

// BadgeSnapshot records the repository badge observed by the publisher.
// Its 30 UTC days of jobs overlap other snapshots and must not be summed.
type BadgeSnapshot struct {
	AsOf       int64 `json:"as_of" firestore:"as_of"`
	Jobs       int64 `json:"jobs" firestore:"jobs"`
	NetSavedMS int64 `json:"net_saved_ms" firestore:"net_saved_ms"`
}

// runRecordV1 keeps the original wire shape closed to new fields.
type runRecordV1 struct {
	V         int64     `json:"v"`
	Mode      string    `json:"mode"`
	Run       Run       `json:"run"`
	Totals    Totals    `json:"totals"`
	Savings   Savings   `json:"savings"`
	Commands  []Command `json:"commands"`
	Truncated bool      `json:"truncated"`
}

type Comparison struct {
	WithoutMS int64 `json:"without_ms" firestore:"without_ms"`
	WithMS    int64 `json:"with_ms" firestore:"with_ms"`
	Matched   int64 `json:"matched" firestore:"matched"`
	Unmatched int64 `json:"unmatched" firestore:"unmatched"`
}

type Cost struct {
	Rates               string `json:"rates" firestore:"rates"`
	USDMicros           int64  `json:"usd_micros" firestore:"usd_micros"`
	PricedMS            int64  `json:"priced_ms" firestore:"priced_ms"`
	UnpricedMS          int64  `json:"unpriced_ms" firestore:"unpriced_ms"`
	ProjectedUSDMicros  int64  `json:"projected_usd_micros" firestore:"projected_usd_micros"`
	ProjectedPricedMS   int64  `json:"projected_priced_ms" firestore:"projected_priced_ms"`
	ProjectedUnpricedMS int64  `json:"projected_unpriced_ms" firestore:"projected_unpriced_ms"`
}

type Run struct {
	ID         int64  `json:"id" firestore:"id"`
	Attempt    int64  `json:"attempt" firestore:"attempt"`
	WorkflowID int64  `json:"workflow_id" firestore:"workflow_id"`
	HeadSHA    string `json:"head_sha" firestore:"head_sha"`
	Event      string `json:"event" firestore:"event"`
	RefKind    string `json:"ref_kind" firestore:"ref_kind"`
	PRNumber   *int64 `json:"pr_number" firestore:"pr_number"`
	StartedAt  int64  `json:"started_at" firestore:"started_at"`
	UpdatedAt  int64  `json:"updated_at" firestore:"updated_at"`
	Conclusion string `json:"conclusion" firestore:"conclusion"`
}
type Totals struct {
	Jobs        int64 `json:"jobs" firestore:"jobs"`
	Tracked     int64 `json:"tracked" firestore:"tracked"`
	Partial     int64 `json:"partial" firestore:"partial"`
	Unavailable int64 `json:"unavailable" firestore:"unavailable"`
	Untracked   int64 `json:"untracked" firestore:"untracked"`
	NotRun      int64 `json:"not_run" firestore:"not_run"`
	Pending     int64 `json:"pending" firestore:"pending"`
	Commands    int64 `json:"commands" firestore:"commands"`
	Skipped     int64 `json:"skipped" firestore:"skipped"`
	Ran         int64 `json:"ran" firestore:"ran"`
	ExitedEarly int64 `json:"exited_early" firestore:"exited_early"`
	Failed      int64 `json:"failed" firestore:"failed"`
	CommandMS   int64 `json:"command_ms" firestore:"command_ms"`
	LookupMS    int64 `json:"lookup_ms" firestore:"lookup_ms"`
	RunnerMS    int64 `json:"runner_ms" firestore:"runner_ms"`
}
type Savings struct {
	RealizedMS      int64 `json:"realized_ms" firestore:"realized_ms"`
	PlannerMS       int64 `json:"planner_ms" firestore:"planner_ms"`
	PostLaunchMS    int64 `json:"post_launch_ms" firestore:"post_launch_ms"`
	ProjectedMS     int64 `json:"projected_ms" firestore:"projected_ms"`
	OverlapCommands int64 `json:"overlap_commands" firestore:"overlap_commands"`
	Unknown         int64 `json:"unknown" firestore:"unknown"`
	Unverified      int64 `json:"unverified" firestore:"unverified"`
	Conflicts       int64 `json:"conflicts" firestore:"conflicts"`
}
type Command struct {
	Cmd       string `json:"cmd" firestore:"cmd"`
	Decision  string `json:"decision" firestore:"decision"`
	MS        *int64 `json:"ms" firestore:"ms"`
	LookupMS  *int64 `json:"lookup_ms" firestore:"lookup_ms"`
	PriorMS   *int64 `json:"prior_ms" firestore:"prior_ms"`
	WithoutMS *int64 `json:"without_ms,omitempty" firestore:"without_ms,omitempty"`
	WithMS    *int64 `json:"with_ms,omitempty" firestore:"with_ms,omitempty"`
}

const (
	maxSafeInteger  int64 = 9007199254740991
	maxCount        int64 = 1000000
	maxMilliseconds int64 = 4320000000000
	maxBadgeAsOf    int64 = 253402300799 // Last Unix second of year 9999.
)

var (
	sha40    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digest32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ratesID  = regexp.MustCompile(`^stoop-rates/[1-9][0-9]{0,5}$`)
	ratesV2  = map[string]int64{
		"github-linux-x64":           6000,
		"github-linux-arm64":         5000,
		"github-linux-slim":          2000,
		"github-windows-x64":         10000,
		"github-windows-arm64":       10000,
		"github-macos":               62000,
		"namespace-linux-amd64-2x4":  2000,
		"namespace-linux-amd64-4x8":  4000,
		"namespace-linux-amd64-8x16": 8000,
	}
	overageV2 = map[string]int64{
		"namespace-linux-amd64-2x4":  3000,
		"namespace-linux-amd64-4x8":  6000,
		"namespace-linux-amd64-8x16": 12000,
	}
)

// parseValue rejects duplicate object keys at every depth before decoding.
func parseValue(d *json.Decoder) (interface{}, error) {
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		out := map[string]interface{}{}
		for d.More() {
			t, err := d.Token()
			if err != nil {
				return nil, err
			}
			k, ok := t.(string)
			if !ok {
				return nil, fmt.Errorf("invalid object key")
			}
			if _, exists := out[k]; exists {
				return nil, fmt.Errorf("duplicate field")
			}
			v, err := parseValue(d)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		_, err = d.Token()
		return out, err
	case '[':
		out := []interface{}{}
		for d.More() {
			v, err := parseValue(d)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err = d.Token()
		return out, err
	default:
		return nil, fmt.Errorf("invalid JSON")
	}
}

// requiredShape distinguishes absent fields and invalid nulls from zero values.
func requiredShape(value interface{}, typ reflect.Type) error {
	if typ.Kind() == reflect.Ptr {
		if value == nil {
			return nil
		}
		return requiredShape(value, typ.Elem())
	}
	if value == nil {
		if typ.Kind() == reflect.Slice {
			return nil
		}
		return fmt.Errorf("unexpected null")
	}
	switch typ.Kind() {
	case reflect.Struct:
		obj, ok := value.(map[string]interface{})
		if !ok {
			return fmt.Errorf("expected object")
		}
		recognized := 0
		for i := range typ.NumField() {
			field := typ.Field(i)
			tag := strings.Split(field.Tag.Get("json"), ",")
			name := tag[0]
			optional := len(tag) > 1 && tag[1] == "omitempty"
			v, exists := obj[name]
			if !exists {
				if optional {
					continue
				}
				return fmt.Errorf("missing field %s", name)
			}
			recognized++
			if optional && v == nil {
				return fmt.Errorf("%s: unexpected null", name)
			}
			if err := requiredShape(v, field.Type); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if recognized != len(obj) {
			return fmt.Errorf("unknown field")
		}
	case reflect.Slice:
		arr, ok := value.([]interface{})
		if !ok {
			return fmt.Errorf("expected array")
		}
		for _, item := range arr {
			if err := requiredShape(item, typ.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
func bounded(value, max int64) bool { return value >= 0 && value <= max }

// A private report may describe a public repository. All standard GitHub
// runners in one attempt must use the same repository visibility.
func (b *Breakdown) matchesVisibility(visibility string) bool {
	if b == nil {
		return true
	}
	if visibility == "internal" {
		visibility = "private"
	}
	for _, row := range b.Classes {
		if strings.HasPrefix(row.Class, "github-") {
			want := "private"
			if row.USDMicrosPerMinute == 0 {
				want = "public"
			}
			if visibility != want {
				return false
			}
		}
	}
	return true
}

func (rec *RunRecord) validateBreakdown(portable bool) error {
	b := rec.Breakdown
	if b == nil {
		return nil
	}
	if !portable && (rec.Cost == nil || rec.Cost.Rates != "stoop-rates/2") {
		return fmt.Errorf("invalid breakdown rate schedule")
	}
	j, t := b.Jobs, &rec.Totals
	if !bounded(j.Full, t.Jobs) || !bounded(j.Stooped, t.Jobs) || !bounded(j.Mixed, t.Jobs) ||
		!bounded(j.Other, t.Jobs) || !bounded(j.NotLaunched, maxCount) {
		return fmt.Errorf("invalid job outcomes")
	}
	classified := j.Full + j.Stooped + j.Mixed
	// An omission may also have a not-run GitHub row. Count that job once.
	overlap := t.Jobs - classified - j.Other
	if classified > t.Tracked || j.Full > t.Ran || j.Stooped+j.Mixed > t.Skipped+t.ExitedEarly ||
		!bounded(overlap, min(t.NotRun, j.NotLaunched)) || (rec.Savings.PlannerMS > 0 && j.NotLaunched == 0) {
		return fmt.Errorf("inconsistent job outcomes")
	}
	if portable {
		// Job publishers have neither GitHub runner classes nor a planner.
		if len(b.Classes) != 0 || j.NotLaunched != 0 {
			return fmt.Errorf("invalid portable job breakdown")
		}
		return nil
	}
	if !b.matchesVisibility(rec.Mode) && (rec.Mode == "public" || !b.matchesVisibility("public")) {
		return fmt.Errorf("inconsistent runner visibility")
	}
	var previous string
	var ms, micros int64
	for _, row := range b.Classes {
		rate, known := ratesV2[row.Class]
		if row.USDMicrosPerMinute == 0 && strings.HasPrefix(row.Class, "github-") {
			rate = 0
		}
		// At most nine distinct rates, each at most 62000. Bounds before
		// multiplication keep the per-class floor and both sums in int64.
		if !known || row.Class <= previous || row.USDMicrosPerMinute != rate ||
			row.RealizedMS <= 0 || row.RealizedMS > maxMilliseconds || row.USDMicros != row.RealizedMS*rate/60000 {
			return fmt.Errorf("invalid runner class")
		}
		previous = row.Class
		ms += row.RealizedMS
		micros += row.USDMicros
	}
	if ms != rec.Cost.PricedMS || micros != rec.Cost.USDMicros {
		return fmt.Errorf("inconsistent runner costs")
	}
	return nil
}

// JobReport is the closed body of POST /v1/jobs. The identity comes from the
// token. Source is Buildkite's repository location; SHA is a job's own claim
// when the token names no commit.
type JobReport struct {
	V          int64       `json:"v"`
	Mode       string      `json:"mode"`
	Seq        int64       `json:"seq"`
	Shard      int64       `json:"shard"`
	Source     string      `json:"source,omitempty"`
	SHA        string      `json:"sha,omitempty"`
	Totals     JobTotals   `json:"totals"`
	StartedAt  int64       `json:"started_at,omitempty"`
	RefKind    string      `json:"ref_kind,omitempty"`
	PR         *int64      `json:"pr,omitempty"`
	Comparison *Comparison `json:"comparison,omitempty"`
	Commands   []Command   `json:"commands,omitempty"`
	Rate       *int64      `json:"rate,omitempty"`
	Facts      *runFacts   `json:"facts,omitempty"`
}

// Keep schema/report-job-v1.json closed to later additions.
type jobReportV1 struct {
	V      int64     `json:"v"`
	Mode   string    `json:"mode"`
	Seq    int64     `json:"seq"`
	Shard  int64     `json:"shard"`
	Source string    `json:"source,omitempty"`
	SHA    string    `json:"sha,omitempty"`
	Totals JobTotals `json:"totals"`
}

// JobTotals are the job's cumulative counts, as stoop summary reports them.
type JobTotals struct {
	Commands        int64 `json:"commands" firestore:"commands"`
	Skipped         int64 `json:"skipped" firestore:"skipped"`
	SkippedShared   int64 `json:"skipped_shared" firestore:"skipped_shared"`
	WouldSkip       int64 `json:"would_skip" firestore:"would_skip"`
	WouldSkipFailed int64 `json:"would_skip_failed" firestore:"would_skip_failed"`
	ExitedEarly     int64 `json:"exited_early" firestore:"exited_early"`
	Ran             int64 `json:"ran" firestore:"ran"`
	Recorded        int64 `json:"recorded" firestore:"recorded"`
	Unrecorded      int64 `json:"unrecorded" firestore:"unrecorded"`
	Failed          int64 `json:"failed" firestore:"failed"`
	Untraced        int64 `json:"untraced" firestore:"untraced"`
	Plain           int64 `json:"plain" firestore:"plain"`
	Off             int64 `json:"off" firestore:"off"`
	LookupMS        int64 `json:"lookup_ms" firestore:"lookup_ms"`
	CommandMS       int64 `json:"command_ms" firestore:"command_ms"`
	SavedMS         int64 `json:"saved_ms" firestore:"saved_ms"`
}

const (
	maxJobReportV1 = 16 << 10
	maxJobReport   = 64 << 10
	maxJobCommands = 256
)

// DecodeJob rejects unknown, missing and duplicate fields and impossible counts.
func DecodeJob(raw []byte) (JobReport, error) {
	var rep JobReport
	if len(raw) > maxJobReport {
		return rep, fmt.Errorf("body too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	shape, err := parseValue(d)
	if err != nil {
		return rep, err
	}
	if _, err := d.Token(); err != io.EOF {
		return rep, fmt.Errorf("trailing JSON")
	}
	obj, ok := shape.(map[string]interface{})
	if !ok {
		return rep, fmt.Errorf("expected object")
	}
	typ := reflect.TypeOf(rep)
	switch obj["v"] {
	case json.Number("1"):
		if len(raw) > maxJobReportV1 {
			return rep, fmt.Errorf("body too large")
		}
		typ = reflect.TypeOf(jobReportV1{})
	case json.Number("2"):
		if obj["started_at"] == nil || obj["ref_kind"] == nil || obj["comparison"] == nil {
			return rep, fmt.Errorf("missing job evidence")
		}
	default:
		return rep, fmt.Errorf("invalid version")
	}
	if err := requiredShape(shape, typ); err != nil {
		return rep, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rep); err != nil {
		return JobReport{}, err
	}
	_, sha := obj["sha"]
	_, source := obj["source"]
	if !oneOf(rep.Mode, "public", "private") || rep.Seq < 1 || rep.Seq > maxSafeInteger ||
		!bounded(rep.Shard, 9999) || (sha && !sha40.MatchString(rep.SHA)) || (source && rep.Source == "") {
		return JobReport{}, fmt.Errorf("invalid job report")
	}
	t := rep.Totals
	for _, count := range []int64{t.Skipped, t.WouldSkip, t.WouldSkipFailed, t.ExitedEarly, t.Ran, t.Recorded, t.Unrecorded, t.Failed, t.Untraced, t.Plain, t.Off} {
		if !bounded(count, t.Commands) {
			return JobReport{}, fmt.Errorf("invalid count")
		}
	}
	if !bounded(t.Commands, maxCount) || !bounded(t.SkippedShared, t.Skipped) ||
		!bounded(t.LookupMS, maxMilliseconds) || !bounded(t.CommandMS, maxMilliseconds) || !bounded(t.SavedMS, maxMilliseconds) {
		return JobReport{}, fmt.Errorf("invalid totals")
	}
	if rep.V == 2 {
		if err := rep.validateEvidence(); err != nil {
			return JobReport{}, err
		}
	}
	return rep, nil
}

func (rep *JobReport) validateEvidence() error {
	if !bounded(rep.StartedAt, maxSafeInteger) || !oneOf(rep.RefKind, "branch", "tag", "pull_request", "merge_queue", "other") ||
		(rep.PR != nil && (*rep.PR < 1 || *rep.PR > maxSafeInteger || !oneOf(rep.RefKind, "pull_request", "merge_queue"))) ||
		(rep.Rate != nil && !bounded(*rep.Rate, 10000000)) || (rep.Facts != nil && rep.Mode != "private") {
		return fmt.Errorf("invalid job metadata")
	}
	if err := validateJobFacts(rep.Facts); err != nil {
		return err
	}
	t := rep.Totals
	// Failure is a status, not a disjoint decision. Older ledgers may have
	// decisions with no category in the current totals.
	if t.Skipped+t.WouldSkip+t.WouldSkipFailed+t.ExitedEarly+t.Ran+t.Recorded+t.Unrecorded+t.Untraced+t.Plain+t.Off > t.Commands {
		return fmt.Errorf("inconsistent job decisions")
	}
	if rep.Commands != nil && int64(len(rep.Commands)) != min(t.Commands, maxJobCommands) {
		return fmt.Errorf("invalid job command count")
	}
	left := *rep.Comparison
	if !bounded(left.WithoutMS, maxMilliseconds) || !bounded(left.WithMS, maxMilliseconds) ||
		!bounded(left.Matched, t.Commands) || !bounded(left.Unmatched, t.Commands) || left.Matched+left.Unmatched != t.Commands {
		return fmt.Errorf("invalid job comparison")
	}
	// Subtract the listed prefix. The remainder must be possible for the
	// unlisted commands, and exactly zero when the list is complete.
	for i := range rep.Commands {
		c := &rep.Commands[i]
		if err := c.validate(); err != nil {
			return err
		}
		switch c.Decision {
		case "skip":
			t.Skipped--
		case "early":
			t.ExitedEarly--
		}
		if c.WithoutMS == nil {
			left.Unmatched--
		} else {
			left.Matched--
			left.WithoutMS -= *c.WithoutMS
			left.WithMS -= *c.WithMS
		}
	}
	if t.Skipped < 0 || t.ExitedEarly < 0 || t.Skipped+t.ExitedEarly > left.Matched+left.Unmatched ||
		left.Matched < 0 || left.Unmatched < 0 || left.WithMS < 0 || left.WithMS > left.WithoutMS ||
		(left.Matched == 0 && left.WithoutMS != 0) || (left.WithoutMS > left.WithMS && t.Skipped+t.ExitedEarly == 0) {
		return fmt.Errorf("inconsistent job comparison")
	}
	return nil
}

// add sums another job's totals.
func (t *JobTotals) add(o JobTotals) {
	t.Commands += o.Commands
	t.Skipped += o.Skipped
	t.SkippedShared += o.SkippedShared
	t.WouldSkip += o.WouldSkip
	t.WouldSkipFailed += o.WouldSkipFailed
	t.ExitedEarly += o.ExitedEarly
	t.Ran += o.Ran
	t.Recorded += o.Recorded
	t.Unrecorded += o.Unrecorded
	t.Failed += o.Failed
	t.Untraced += o.Untraced
	t.Plain += o.Plain
	t.Off += o.Off
	t.LookupMS += o.LookupMS
	t.CommandMS += o.CommandMS
	t.SavedMS += o.SavedMS
}

// DecodeRun rejects unknown, missing and duplicate fields, unsanitized strings,
// non-integral numbers, and inconsistent counters.
func DecodeRun(raw []byte) (RunRecord, error) {
	var rec RunRecord
	if len(raw) > 256*1024 {
		return rec, fmt.Errorf("body too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	shape, err := parseValue(d)
	if err != nil {
		return rec, err
	}
	if _, err := d.Token(); err != io.EOF {
		return rec, fmt.Errorf("trailing JSON")
	}
	obj, ok := shape.(map[string]interface{})
	if !ok {
		return rec, fmt.Errorf("expected object")
	}
	version, ok := obj["v"].(json.Number)
	if !ok {
		return rec, fmt.Errorf("invalid version")
	}
	var typ reflect.Type
	switch version.String() {
	case "1":
		typ = reflect.TypeOf(runRecordV1{})
	case "2":
		typ = reflect.TypeOf(rec)
		if obj["cost"] == nil {
			return rec, fmt.Errorf("missing cost")
		}
	default:
		return rec, fmt.Errorf("invalid version")
	}
	if err := requiredShape(shape, typ); err != nil {
		return rec, err
	}
	if entries, ok := obj["commands"].([]interface{}); ok {
		for _, entry := range entries {
			command, ok := entry.(map[string]interface{})
			if !ok {
				return rec, fmt.Errorf("invalid command")
			}
			_, without := command["without_ms"]
			_, with := command["with_ms"]
			if without != with || (version.String() == "1" && without) {
				return rec, fmt.Errorf("invalid command comparison")
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rec); err != nil {
		return RunRecord{}, err
	}
	return validateRunRecord(rec, false)
}

// The portable projection uses explicit per-job rates, never the GitHub rate
// table. Only DecodeRun accepts the wire format posted to the GitHub route.
func validateRunRecord(rec RunRecord, portable bool) (RunRecord, error) {
	r, t, s := rec.Run, rec.Totals, rec.Savings
	if (rec.V != 1 && rec.V != 2) || !oneOf(rec.Mode, "public", "private") ||
		r.ID < 1 || r.ID > maxSafeInteger || r.WorkflowID < 1 || r.WorkflowID > maxSafeInteger ||
		r.Attempt < 1 || r.Attempt > 10000 || !sha40.MatchString(r.HeadSHA) ||
		!oneOf(r.Event, "push", "pull_request", "pull_request_target", "merge_group", "schedule", "workflow_dispatch", "other") ||
		!oneOf(r.RefKind, "pull_request", "merge_queue", "branch", "tag", "other") ||
		!oneOf(r.Conclusion, "success", "failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", "startup_failure", "other") ||
		!bounded(r.StartedAt, maxSafeInteger) || !bounded(r.UpdatedAt, maxSafeInteger) || r.UpdatedAt < r.StartedAt ||
		(r.PRNumber != nil && (*r.PRNumber < 1 || *r.PRNumber > maxSafeInteger)) {
		return RunRecord{}, fmt.Errorf("invalid run")
	}
	counts := []int64{t.Tracked, t.Partial, t.Unavailable, t.Untracked, t.NotRun, t.Pending, t.Commands, t.Skipped, t.Ran, t.ExitedEarly, t.Failed, s.OverlapCommands, s.Unknown, s.Unverified, s.Conflicts}
	if !bounded(t.Jobs, 10000) {
		return RunRecord{}, fmt.Errorf("invalid jobs")
	}
	for _, count := range counts {
		if !bounded(count, maxCount) {
			return RunRecord{}, fmt.Errorf("invalid count")
		}
	}
	for _, ms := range []int64{t.CommandMS, t.LookupMS, t.RunnerMS, s.RealizedMS, s.PlannerMS, s.PostLaunchMS, s.ProjectedMS} {
		if !bounded(ms, maxMilliseconds) {
			return RunRecord{}, fmt.Errorf("invalid duration")
		}
	}
	if t.Tracked+t.Partial+t.Unavailable+t.Untracked+t.NotRun+t.Pending != t.Jobs ||
		t.Skipped+t.Ran+t.ExitedEarly > t.Commands || t.Failed > t.Commands ||
		s.RealizedMS != s.PlannerMS+s.PostLaunchMS ||
		(s.PostLaunchMS > 0 && t.Skipped+t.ExitedEarly == 0) {
		return RunRecord{}, fmt.Errorf("inconsistent totals")
	}
	if portable && (rec.Cost == nil || rec.Cost.Rates != "job-rates/1") {
		return RunRecord{}, fmt.Errorf("invalid job rate schedule")
	}
	if c := rec.Cost; c != nil {
		maxPerMS := int64(10)
		if portable {
			maxPerMS = 167 // ceil(10000000 microdollars / 60000 ms)
		}
		if (!portable && !ratesID.MatchString(c.Rates)) ||
			!bounded(c.USDMicros, maxSafeInteger) || !bounded(c.ProjectedUSDMicros, maxSafeInteger) ||
			!bounded(c.PricedMS, maxMilliseconds) || !bounded(c.UnpricedMS, maxMilliseconds) ||
			!bounded(c.ProjectedPricedMS, maxMilliseconds) || !bounded(c.ProjectedUnpricedMS, maxMilliseconds) ||
			c.PricedMS+c.UnpricedMS != s.RealizedMS || c.ProjectedPricedMS+c.ProjectedUnpricedMS != s.ProjectedMS ||
			c.USDMicros > c.PricedMS*maxPerMS || c.ProjectedUSDMicros > c.ProjectedPricedMS*10 {
			return RunRecord{}, fmt.Errorf("invalid cost")
		}
	}
	if err := rec.validateBreakdown(portable); err != nil {
		return RunRecord{}, err
	}
	if c := rec.Comparison; c != nil {
		if !bounded(c.WithoutMS, maxMilliseconds) || !bounded(c.WithMS, maxMilliseconds) ||
			!bounded(c.Matched, maxCount) || !bounded(c.Unmatched, maxCount) ||
			(c.Matched == 0 && (c.WithoutMS != 0 || c.WithMS != 0)) ||
			c.WithMS > c.WithoutMS || c.WithoutMS-c.WithMS != s.RealizedMS {
			return RunRecord{}, fmt.Errorf("invalid comparison")
		}
	}
	if b := rec.BadgeSnapshot; b != nil {
		if b.AsOf < 1 || b.AsOf > maxBadgeAsOf || b.Jobs < 1 || b.Jobs > maxSafeInteger ||
			b.NetSavedMS < -maxSafeInteger || b.NetSavedMS > maxSafeInteger {
			return RunRecord{}, fmt.Errorf("invalid badge snapshot")
		}
	}
	if len(rec.Commands) > 1024 || (rec.Truncated && len(rec.Commands) != 1024) {
		return RunRecord{}, fmt.Errorf("invalid command cap")
	}
	for i := range rec.Commands {
		if err := rec.Commands[i].validate(); err != nil {
			return RunRecord{}, err
		}
	}
	return rec, nil
}

func (c *Command) validate() error {
	if !digest32.MatchString(c.Cmd) || !oneOf(c.Decision, "run", "skip", "early", "unknown") {
		return fmt.Errorf("invalid command")
	}
	for _, p := range []*int64{c.MS, c.LookupMS, c.PriorMS} {
		if p != nil && !bounded(*p, maxSafeInteger) {
			return fmt.Errorf("invalid command duration")
		}
	}
	if (c.WithoutMS == nil) != (c.WithMS == nil) {
		return fmt.Errorf("invalid command comparison")
	}
	if c.WithoutMS != nil &&
		(!bounded(*c.WithoutMS, maxMilliseconds) || !bounded(*c.WithMS, *c.WithoutMS) ||
			(c.Decision == "run" && *c.WithMS != *c.WithoutMS) ||
			(c.Decision == "skip" && *c.WithMS != 0) ||
			!oneOf(c.Decision, "run", "skip", "early")) {
		return fmt.Errorf("inconsistent command comparison")
	}
	return nil
}
