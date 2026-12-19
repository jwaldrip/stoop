package schema

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestSharedReportVectors(t *testing.T) {
	data, err := os.ReadFile("../../schema/report-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Valid bool   `json:"valid"`
		Body  string `json:"body"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		_, err := Decode([]byte(vector.Body))
		if (err == nil) != vector.Valid {
			t.Errorf("Decode(%q): %v", vector.Body, err)
		}
	}
}

func validReport() Report {
	return Report{V: 1, Source: GitHubActions, Report: strings.Repeat("a", 32), Seq: 1, Project: strings.Repeat("b", 64), Counters: Counters{Checks: 2, Skipped: 1, SavedMS: 10, LargestSavedMS: 10}}
}

func TestSchemaParity(t *testing.T) {
	bytes, err := os.ReadFile("../../schema/metrics-report-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
		OptionalFields []struct {
			Name string `json:"name"`
		} `json:"optional_fields"`
	}
	if err = json.Unmarshal(bytes, &spec); err != nil {
		t.Fatal(err)
	}
	var got []string
	var fields func(reflect.Type)
	fields = func(typ reflect.Type) {
		for i := range typ.NumField() {
			f := typ.Field(i)
			if f.Anonymous {
				fields(f.Type)
			} else {
				got = append(got, strings.Split(f.Tag.Get("json"), ",")[0])
			}
		}
	}
	fields(reflect.TypeOf(Report{}))
	var want []string
	for _, field := range spec.Fields {
		want = append(want, field.Name)
	}
	for _, field := range spec.OptionalFields {
		want = append(want, field.Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("report fields %v != %v", got, want)
	}
}

func TestBoundsAndRules(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Report)
	}{
		{"version", func(r *Report) { r.V = 2 }},
		{"source", func(r *Report) { r.Source = "other" }},
		{"report", func(r *Report) { r.Report = strings.Repeat("A", 32) }},
		{"project", func(r *Report) { r.Project = "abc" }},
		{"seq-low", func(r *Report) { r.Seq = 0 }},
		{"seq-high", func(r *Report) { r.Seq = 1_000_001 }},
		{"dev-seq", func(r *Report) { r.Source = Developer; r.Seq = 2 }},
		{"checks-low", func(r *Report) { r.Checks = 0 }},
		{"checks-high", func(r *Report) { r.Checks = 1_000_001 }},
		{"skip-low", func(r *Report) { r.Skipped = -1 }},
		{"skip-high", func(r *Report) { r.Skipped = 3 }},
		{"unknown-low", func(r *Report) { r.SkippedUnknown = -1 }},
		{"unknown-high", func(r *Report) { r.SkippedUnknown = 2 }},
		{"saved-low", func(r *Report) { r.SavedMS = -1 }},
		{"saved-high", func(r *Report) { r.SavedMS = 604_800_001 }},
		{"overhead-low", func(r *Report) { r.OverheadMS = -1 }},
		{"overhead-high", func(r *Report) { r.OverheadMS = 604_800_001 }},
		{"largest-low", func(r *Report) { r.LargestSavedMS = -1 }},
		{"largest-high", func(r *Report) { r.SavedMS = 604_800_000; r.LargestSavedMS = 432_000_001 }},
		{"largest-over-sum", func(r *Report) { r.LargestSavedMS = 11 }},
		{"age-low", func(r *Report) { r.LongestUnchangedS = -1 }},
		{"age-high", func(r *Report) { r.LongestUnchangedS = 31_536_001 }},
		{"inputs-low", func(r *Report) { r.InputsChecked = -1 }},
		{"inputs-high", func(r *Report) { r.InputsChecked = 10_000_000_001 }},
		{"saved-unknown", func(r *Report) { r.SkippedUnknown = 1 }},
		{"baseline-negative", func(r *Report) { n := int64(-1); r.BaselineMS = &n }},
		{"baseline-below-saved", func(r *Report) { n := int64(9); r.BaselineMS = &n }},
		{"baseline-high", func(r *Report) { n := int64(1_209_600_001); r.BaselineMS = &n }},
		{"baseline-unknown", func(r *Report) {
			n := int64(10)
			r.BaselineMS = &n
			r.SkippedUnknown = 1
			r.SavedMS = 0
			r.LargestSavedMS = 0
		}},
		{"developer-baseline", func(r *Report) { n := int64(10); r.BaselineMS = &n; r.Source = Developer }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := validReport()
			tc.mutate(&r)
			b, _ := json.Marshal(r)
			if _, err := Decode(b); err == nil {
				t.Fatal("invalid report accepted")
			}
		})
	}
	good := validReport()
	b, _ := json.Marshal(good)
	if _, err := Decode(b); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalWire(t *testing.T) {
	r := validReport()
	b, _ := json.Marshal(r)
	s := string(b)
	variants := []string{
		" " + s, s + " ", strings.Replace(s, `"v":1`, `"V":1`, 1),
		strings.Replace(s, `"v":1`, `"v":1,"v":1`, 1),
		strings.Replace(s, `"v":1`, `"v":1,"extra":0`, 1),
		strings.Replace(s, `"v":1`, `"v":1.0`, 1),
		strings.Replace(s, `"seq":1`, `"seq":-0`, 1),
		strings.Replace(s, `"v":1,"source":"github-actions"`, `"source":"github-actions","v":1`, 1),
		strings.TrimSuffix(s, "}") + `,"baseline_ms":null}`,
		strings.Replace(s, `"v":1`, `"v":1,"baseline_ms":10`, 1),
	}
	for _, v := range variants {
		if _, err := Decode([]byte(v)); err == nil {
			t.Fatalf("accepted noncanonical %s", v)
		}
	}
}

func TestBaselineZeroAndUpperBound(t *testing.T) {
	for _, n := range []int64{0, 1_209_600_000} {
		r := validReport()
		r.SavedMS, r.LargestSavedMS = 0, 0
		r.BaselineMS = &n
		b, _ := json.Marshal(r)
		if _, err := Decode(b); err != nil {
			t.Fatalf("baseline %d: %v", n, err)
		}
	}
}

func TestValidUpperBounds(t *testing.T) {
	r := Report{
		V: 1, Source: GitHubActions, Report: strings.Repeat("a", 32),
		Seq: 1_000_000, Project: strings.Repeat("b", 64),
		Counters: Counters{
			Checks: 1_000_000, Skipped: 1_000_000, SkippedUnknown: 999_999,
			SavedMS: 604_800_000, OverheadMS: 604_800_000, LargestSavedMS: 432_000_000,
			LongestUnchangedS: 31_536_000, InputsChecked: 10_000_000_000,
		},
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(b); err != nil {
		t.Fatal(err)
	}
}
