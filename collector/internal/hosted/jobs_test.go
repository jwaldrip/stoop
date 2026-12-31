package hosted

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func sampleJobV2(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../schema/report-job-v2-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func jobJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDecodeJobVersions(t *testing.T) {
	legacy := jobBody("private", 1, 3, 2)
	v2 := sampleJobV2(t)
	for body, maxBytes := range map[string]int{legacy: 16 << 10, v2: 64 << 10} {
		padded := []byte(body + strings.Repeat(" ", maxBytes-len(body)))
		if _, err := DecodeJob(padded); err != nil {
			t.Fatalf("refused %d bytes: %v", maxBytes, err)
		}
		if _, err := DecodeJob(append(padded, ' ')); err == nil {
			t.Fatalf("accepted %d bytes", maxBytes+1)
		}
	}
	v1, err := DecodeJob([]byte(legacy))
	if err != nil || v1.V != 1 || v1.Comparison != nil || v1.Rate != nil || v1.Commands != nil || v1.Facts != nil {
		t.Fatalf("legacy report gained measurements: %+v, %v", v1, err)
	}
	for _, field := range []string{`"started_at":0`, `"ref_kind":"branch"`, `"pr":1`, `"comparison":{}`, `"commands":[]`, `"rate":0`, `"facts":{}`} {
		if _, err := DecodeJob([]byte("{" + field + "," + legacy[1:])); err == nil {
			t.Fatalf("legacy version accepted %s", field)
		}
	}
	r, err := DecodeJob([]byte(v2))
	if err != nil || r.V != 2 || r.PR == nil || *r.PR != 17 || r.Rate == nil || *r.Rate != 0 ||
		r.Comparison == nil || *r.Comparison != (Comparison{WithoutMS: 2210, WithMS: 1525, Matched: 3, Unmatched: 1}) ||
		len(r.Commands) != 4 || r.Commands[3].WithMS != nil || r.Facts == nil || r.Facts.Jobs == nil || r.Facts.Jobs.RunnerMS == nil {
		t.Fatalf("v2 vector: %+v, %v", r, err)
	}
	r.Facts, r.Rate, r.Mode = nil, nil, "public"
	if public, err := DecodeJob([]byte(jobJSON(t, r))); err != nil || len(public.Commands) != 4 || public.Rate != nil {
		t.Fatalf("public opted-in report: %+v, %v", public, err)
	}
	r.Commands = nil
	if aggregate, err := DecodeJob([]byte(jobJSON(t, r))); err != nil || aggregate.Comparison == nil || aggregate.Commands != nil {
		t.Fatalf("aggregate-only report: %+v, %v", aggregate, err)
	}
}

func TestDecodeJobRejectsInvalidEvidence(t *testing.T) {
	v2 := sampleJobV2(t)
	for name, replace := range map[string][2]string{
		"unknown version":    {`"v": 2`, `"v": 3`},
		"trailing object":    {`"v": 2`, `"v": 2} {`},
		"unknown identity":   {`"v": 2`, `"tenant": "a", "v": 2`},
		"duplicate version":  {`"v": 2`, `"v": 2, "v": 2`},
		"missing start":      {`"started_at": 1767225600,`, ``},
		"negative start":     {`1767225600`, `-1`},
		"missing ref":        {`"ref_kind": "pull_request",`, ``},
		"unrecognized ref":   {`"pull_request"`, `"head"`},
		"PR on branch":       {`"pull_request"`, `"branch"`},
		"zero PR":            {`"pr": 17`, `"pr": 0`},
		"null PR":            {`"pr": 17`, `"pr": null`},
		"impossible totals":  {`"ran": 1`, `"ran": 2`},
		"missing comparison": {`"comparison": {"without_ms": 2210, "with_ms": 1525, "matched": 3, "unmatched": 1},`, ``},
		"missing count":      {`"matched": 3,`, ``},
		"duplicate count":    {`"matched": 3`, `"matched": 1, "matched": 3`},
		"bad coverage":       {`"matched": 3`, `"matched": 2`},
		"unlisted mismatch":  {`"matched": 3, "unmatched": 1`, `"matched": 4, "unmatched": 0`},
		"excess duration":    {`"without_ms": 2210`, `"without_ms": 4320000000001`},
		"excess pair sum":    {`"with_ms": 1525`, `"with_ms": 1524`},
		"inexact pair sum":   {`"with_ms": 1525`, `"with_ms": 1526`},
		"unknown command":    {`"decision": "run"`, `"decision": "run", "argv": "private"`},
		"duplicate command":  {`"decision": "run"`, `"decision": "run", "decision": "run"`},
		"invalid digest":     {`f19450376ecdbc5ad1b99b111f8cc0ce`, `F19450376ecdbc5ad1b99b111f8cc0ce`},
		"missing nullable":   {`"prior_ms": null,`, ``},
		"invalid decision":   {`"decision": "run"`, `"decision": "other"`},
		"decision mismatch":  {`"decision": "early"`, `"decision": "skip"`},
		"incomplete pair":    {`, "with_ms": 1200`, ``},
		"null pair":          {`"with_ms": 1200`, `"with_ms": null`},
		"nonzero skip":       {`"with_ms": 0`, `"with_ms": 1`},
		"negative duration":  {`"ms": 1200`, `"ms": -1`},
		"null rate":          {`"rate": 0`, `"rate": null`},
		"excess rate":        {`"rate": 0`, `"rate": 10000001`},
		"negative rate":      {`"rate": 0`, `"rate": -1`},
		"public snapshot":    {`"mode": "private"`, `"mode": "public"`},
		"unknown status":     {`"running"`, `"queued"`},
		"private job name":   {`"total": 5`, `"total": 5, "name": "private"`},
		"overlap":            {`"pending": 1`, `"pending": 5`},
		"missing coverage":   {`"runner_ms": 0,`, ``},
		"negative runner":    {`"runner_ms": 0`, `"runner_ms": -1`},
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(v2, replace[0], replace[1], 1)
			if body == v2 {
				t.Fatal("vector no longer contains mutation target")
			}
			if _, err := DecodeJob([]byte(body)); err == nil {
				t.Fatal("accepted invalid report")
			}
		})
	}
}

func TestDecodeJobCommandPrefix(t *testing.T) {
	r, err := DecodeJob([]byte(sampleJobV2(t)))
	if err != nil {
		t.Fatal(err)
	}
	rate := int64(10000000)
	r.Rate = &rate
	r.Totals = JobTotals{Commands: 257, Ran: 256, Skipped: 1}
	r.Comparison = &Comparison{Matched: 257, WithoutMS: 20}
	zero := int64(0)
	c := Command{Cmd: strings.Repeat("a", 32), Decision: "run", WithoutMS: &zero, WithMS: &zero}
	r.Commands = make([]Command, 257)
	for i := range r.Commands {
		r.Commands[i] = c
	}
	r.Commands[256].Decision = "skip"
	r.Commands[256].WithoutMS = &r.Comparison.WithoutMS
	for _, n := range []int{257, 256, 255} {
		r.Commands = r.Commands[:n]
		_, err := DecodeJob([]byte(jobJSON(t, r)))
		if (err == nil) != (n == 256) {
			t.Fatalf("%d entries, 257 commands: %v", n, err)
		}
	}
	r.Commands, r.Totals.Skipped = nil, 0
	if _, err := DecodeJob([]byte(jobJSON(t, r))); err == nil {
		t.Fatal("accepted savings with no skip or early exit")
	}
	r.Comparison.Matched, r.Comparison.Unmatched, r.Totals.Skipped = 0, 257, 1
	if _, err := DecodeJob([]byte(jobJSON(t, r))); err == nil {
		t.Fatal("accepted nonzero full time with no matches")
	}
}

func TestPortableJobRatesStaySeparate(t *testing.T) {
	r, err := DecodeRun(sampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	r.Savings = Savings{RealizedMS: 15, PostLaunchMS: 15}
	r.Comparison = &Comparison{WithoutMS: 65, WithMS: 50, Matched: 2}
	r.Cost = &Cost{Rates: "job-rates/1", PricedMS: 15, USDMicros: 2500}
	r.Breakdown = &Breakdown{Jobs: JobOutcomes{Mixed: 1}}
	if _, err := validateRunRecord(r, true); err != nil {
		t.Fatalf("explicit job rate: %v", err)
	}
	if _, err := DecodeRun([]byte(jobJSON(t, r))); err == nil {
		t.Fatal("GitHub accepted portable job pricing")
	}
	r.Cost.USDMicros = r.Cost.PricedMS*167 + 1
	if _, err := validateRunRecord(r, true); err == nil {
		t.Fatal("accepted out-of-bounds job price")
	}
	r.Cost.USDMicros = 0
	r.Breakdown.Classes = []RateClass{{Class: "github-linux-x64", RealizedMS: 15}}
	if _, err := validateRunRecord(r, true); err == nil {
		t.Fatal("portable projection accepted GitHub classes")
	}
}
