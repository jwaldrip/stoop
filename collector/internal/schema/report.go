package schema

import (
	"bytes"
	"encoding/json"
	"errors"
)

const MaxBytes = 1024
const (
	GitHubActions = "github-actions"
	Developer     = "developer"
)

var ErrInvalid = errors.New("invalid report")

type Counters struct {
	Checks            int64 `json:"checks" firestore:"checks"`
	Skipped           int64 `json:"skipped" firestore:"skipped"`
	SkippedUnknown    int64 `json:"skipped_unknown" firestore:"skipped_unknown"`
	SavedMS           int64 `json:"saved_ms" firestore:"saved_ms"`
	OverheadMS        int64 `json:"overhead_ms" firestore:"overhead_ms"`
	LargestSavedMS    int64 `json:"largest_saved_ms" firestore:"largest_saved_ms"`
	LongestUnchangedS int64 `json:"longest_unchanged_s" firestore:"longest_unchanged_s"`
	InputsChecked     int64 `json:"inputs_checked" firestore:"inputs_checked"`
}

type Report struct {
	V       int64  `json:"v"`
	Source  string `json:"source"`
	Report  string `json:"report"`
	Seq     int64  `json:"seq"`
	Project string `json:"project"`
	Counters
	BaselineMS *int64 `json:"baseline_ms,omitempty"`
	WorkMS     *int64 `json:"work_ms,omitempty"`
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (r Report) Valid() bool {
	c := r.Counters
	return r.V == 1 && (r.Source == GitHubActions || r.Source == Developer) &&
		lowerHex(r.Report, 32) && lowerHex(r.Project, 64) &&
		r.Seq >= 1 && r.Seq <= 1_000_000 && (r.Source != Developer || r.Seq == 1) &&
		c.Checks >= 1 && c.Checks <= 1_000_000 && c.Skipped >= 0 && c.Skipped <= c.Checks &&
		c.SkippedUnknown >= 0 && c.SkippedUnknown <= c.Skipped &&
		c.SavedMS >= 0 && c.SavedMS <= 604_800_000 && c.OverheadMS >= 0 && c.OverheadMS <= 604_800_000 &&
		c.LargestSavedMS >= 0 && c.LargestSavedMS <= 432_000_000 && c.LargestSavedMS <= c.SavedMS &&
		c.LongestUnchangedS >= 0 && c.LongestUnchangedS <= 31_536_000 && c.InputsChecked >= 0 && c.InputsChecked <= 10_000_000_000 &&
		(c.SavedMS == 0 || c.Skipped > c.SkippedUnknown) &&
		(r.BaselineMS == nil || (r.Source == GitHubActions && *r.BaselineMS >= c.SavedMS && *r.BaselineMS <= 1_209_600_000 && c.SkippedUnknown == 0)) &&
		(r.WorkMS == nil || (r.BaselineMS != nil && *r.WorkMS >= 0 && *r.WorkMS <= *r.BaselineMS &&
			*r.BaselineMS-*r.WorkMS >= c.SavedMS && (c.Skipped != 0 || *r.WorkMS == *r.BaselineMS)))
}

// Decode accepts only the compact, canonical encoding emitted by the client.
func Decode(body []byte) (Report, error) {
	var r Report
	if len(body) > MaxBytes || json.Unmarshal(body, &r) != nil || !r.Valid() {
		return Report{}, ErrInvalid
	}
	encoded, err := json.Marshal(r)
	if err != nil || !bytes.Equal(body, encoded) {
		return Report{}, ErrInvalid
	}
	return r, nil
}

func (c Counters) Monotone(old Counters) bool {
	return c.Checks >= old.Checks && c.Skipped >= old.Skipped && c.SkippedUnknown >= old.SkippedUnknown &&
		c.SavedMS >= old.SavedMS && c.OverheadMS >= old.OverheadMS && c.LargestSavedMS >= old.LargestSavedMS &&
		c.LongestUnchangedS >= old.LongestUnchangedS && c.InputsChecked >= old.InputsChecked
}
