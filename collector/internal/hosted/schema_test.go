package hosted

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func sample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../schema/hosted-run-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sampleV2(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/run-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeRunStrict(t *testing.T) {
	raw := sample(t)
	if _, err := DecodeRun(raw); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(map[string]interface{}){
		"missing field":      func(m map[string]interface{}) { delete(m, "commands") },
		"unknown field":      func(m map[string]interface{}) { m["secret"] = "should not persist" },
		"nested extra field": func(m map[string]interface{}) { m["run"].(map[string]interface{})["title"] = "sensitive" },
		"null bool":          func(m map[string]interface{}) { m["truncated"] = nil },
		"free text enum":     func(m map[string]interface{}) { m["run"].(map[string]interface{})["event"] = "secret job" },
		"raw command": func(m map[string]interface{}) {
			m["commands"].([]interface{})[0].(map[string]interface{})["cmd"] = "go test ./private"
		},
		"uppercase digest": func(m map[string]interface{}) {
			m["run"].(map[string]interface{})["head_sha"] = "0123456789ABCDEF0123456789abcdef01234567"
		},
		"unsafe id": func(m map[string]interface{}) {
			m["run"].(map[string]interface{})["id"] = json.Number("9007199254740992")
		},
		"negative count": func(m map[string]interface{}) { m["totals"].(map[string]interface{})["failed"] = -1 },
		"oversize time": func(m map[string]interface{}) {
			m["totals"].(map[string]interface{})["runner_ms"] = int64(4320000000001)
		},
		"attempt too high":           func(m map[string]interface{}) { m["run"].(map[string]interface{})["attempt"] = 10001 },
		"reversed time":              func(m map[string]interface{}) { m["run"].(map[string]interface{})["updated_at"] = 0 },
		"coverage sum":               func(m map[string]interface{}) { m["totals"].(map[string]interface{})["tracked"] = 0 },
		"duplicate command meanings": func(m map[string]interface{}) { m["totals"].(map[string]interface{})["ran"] = 2 },
		"early overlap":              func(m map[string]interface{}) { m["totals"].(map[string]interface{})["exited_early"] = 2 },
		"savings sum":                func(m map[string]interface{}) { m["savings"].(map[string]interface{})["realized_ms"] = 42 },
		"savings without skip": func(m map[string]interface{}) {
			totals := m["totals"].(map[string]interface{})
			totals["skipped"] = 0
			totals["exited_early"] = 0
		},
		"unearned truncation": func(m map[string]interface{}) { m["truncated"] = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			var m map[string]interface{}
			d := json.NewDecoder(strings.NewReader(string(raw)))
			d.UseNumber()
			if err := d.Decode(&m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = DecodeRun(b); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
	for name, body := range map[string][]byte{
		"duplicate key":        []byte(strings.Replace(string(raw), `"v": 1`, `"v": 1, "v": 1`, 1)),
		"nested duplicate key": []byte(strings.Replace(string(raw), `"id": 123`, `"id": 123, "id": 123`, 1)),
		"trailing json":        append(append([]byte{}, raw...), []byte(" {}")...),
		"oversized":            make([]byte, 256*1024+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRun(body); err == nil {
				t.Fatal("accepted malformed payload")
			}
		})
	}
}

func TestDecodeRunV2WireAndStoredReadback(t *testing.T) {
	raw := sampleV2(t)
	rec, err := DecodeRun(raw)
	if err != nil || rec.Cost == nil || rec.Cost.USDMicros != 60 || rec.Cost.PricedMS != 20 || rec.Cost.UnpricedMS != 5 ||
		rec.Comparison == nil || *rec.Comparison != (Comparison{WithoutMS: 75, WithMS: 50, Matched: 3, Unmatched: 0}) ||
		len(rec.Commands) != 2 || rec.Commands[1].WithoutMS == nil || *rec.Commands[1].WithoutMS != 15 ||
		rec.Commands[1].WithMS == nil || *rec.Commands[1].WithMS != 0 {
		t.Fatalf("v2 record: %+v, %v", rec, err)
	}
	// Simulate the stored record's JSON round trip into the production presenter.
	for _, original := range [][]byte{sample(t), raw} {
		var stored RunRecord
		if err := json.Unmarshal(original, &stored); err != nil {
			t.Fatal(err)
		}
		persisted, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]interface{}
		if err := json.Unmarshal(persisted, &fields); err != nil {
			t.Fatal(err)
		}
		fields["branch"], fields["workflow"] = nil, nil
		row, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		presented, err := dashboardDecodeRow(row, stored.Mode)
		if err != nil || presented.V != stored.V || (presented.Cost == nil) != (stored.V == 1) ||
			(presented.Comparison == nil) != (stored.Comparison == nil) ||
			(stored.Comparison != nil && *presented.Comparison != *stored.Comparison) ||
			(stored.V == 2 && (presented.Commands[1].WithoutMS == nil || *presented.Commands[1].WithoutMS != 15 ||
				presented.Commands[1].WithMS == nil || *presented.Commands[1].WithMS != 0)) {
			t.Fatalf("present v%d: %+v %v", stored.V, presented, err)
		}
		other := "public"
		if stored.Mode == "public" {
			other = "private"
		}
		if _, err := dashboardDecodeRow(row, other); err == nil {
			t.Fatal("accepted mode mismatch")
		}
	}

	cases := map[string]func(map[string]interface{}){
		"missing cost":       func(m map[string]interface{}) { delete(m, "cost") },
		"null cost":          func(m map[string]interface{}) { m["cost"] = nil },
		"v1 cost":            func(m map[string]interface{}) { m["v"] = 1 },
		"future version":     func(m map[string]interface{}) { m["v"] = 3 },
		"unknown cost field": func(m map[string]interface{}) { m["cost"].(map[string]interface{})["label"] = "private" },
		"missing cost field": func(m map[string]interface{}) { delete(m["cost"].(map[string]interface{}), "usd_micros") },
		"null cost field":    func(m map[string]interface{}) { m["cost"].(map[string]interface{})["usd_micros"] = nil },
		"invalid rates":      func(m map[string]interface{}) { m["cost"].(map[string]interface{})["rates"] = "stoop-rates/0" },
		"realized mismatch":  func(m map[string]interface{}) { m["cost"].(map[string]interface{})["priced_ms"] = 19 },
		"projected mismatch": func(m map[string]interface{}) { m["cost"].(map[string]interface{})["projected_unpriced_ms"] = 3 },
		"zero priced cost": func(m map[string]interface{}) {
			c := m["cost"].(map[string]interface{})
			c["priced_ms"], c["unpriced_ms"] = 0, 25
		},
		"too expensive":            func(m map[string]interface{}) { m["cost"].(map[string]interface{})["usd_micros"] = 201 },
		"projected too expensive":  func(m map[string]interface{}) { m["cost"].(map[string]interface{})["projected_usd_micros"] = 101 },
		"negative":                 func(m map[string]interface{}) { m["cost"].(map[string]interface{})["unpriced_ms"] = -1 },
		"fractional":               func(m map[string]interface{}) { m["cost"].(map[string]interface{})["usd_micros"] = 1.5 },
		"null comparison":          func(m map[string]interface{}) { m["comparison"] = nil },
		"unknown comparison field": func(m map[string]interface{}) { m["comparison"].(map[string]interface{})["label"] = "private" },
		"missing comparison field": func(m map[string]interface{}) { delete(m["comparison"].(map[string]interface{}), "matched") },
		"null comparison field":    func(m map[string]interface{}) { m["comparison"].(map[string]interface{})["matched"] = nil },
		"negative comparison":      func(m map[string]interface{}) { m["comparison"].(map[string]interface{})["with_ms"] = -1 },
		"oversize comparison": func(m map[string]interface{}) {
			m["comparison"].(map[string]interface{})["without_ms"] = int64(4320000000001)
		},
		"oversize matched":         func(m map[string]interface{}) { m["comparison"].(map[string]interface{})["matched"] = 1000001 },
		"oversize unmatched":       func(m map[string]interface{}) { m["comparison"].(map[string]interface{})["unmatched"] = 1000001 },
		"empty matched with times": func(m map[string]interface{}) { m["comparison"].(map[string]interface{})["matched"] = 0 },
		"comparison work exceeds full": func(m map[string]interface{}) {
			m["comparison"].(map[string]interface{})["with_ms"] = 76
		},
		"comparison disagrees with realized": func(m map[string]interface{}) {
			m["comparison"].(map[string]interface{})["without_ms"] = 76
		},
		"run with unequal work": func(m map[string]interface{}) {
			m["commands"].([]interface{})[0].(map[string]interface{})["with_ms"] = 49
		},
		"skip with work": func(m map[string]interface{}) {
			m["commands"].([]interface{})[1].(map[string]interface{})["with_ms"] = 1
		},
		"early work exceeds full": func(m map[string]interface{}) {
			c := m["commands"].([]interface{})[0].(map[string]interface{})
			c["decision"], c["with_ms"] = "early", 51
		},
		"unknown with pair": func(m map[string]interface{}) {
			m["commands"].([]interface{})[0].(map[string]interface{})["decision"] = "unknown"
		},
		"missing pair": func(m map[string]interface{}) {
			delete(m["commands"].([]interface{})[0].(map[string]interface{}), "with_ms")
		},
		"null pair": func(m map[string]interface{}) {
			m["commands"].([]interface{})[0].(map[string]interface{})["without_ms"] = nil
		},
		"oversize pair": func(m map[string]interface{}) {
			m["commands"].([]interface{})[0].(map[string]interface{})["with_ms"] = int64(4320000000001)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			var m map[string]interface{}
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeRun(b); err == nil {
				t.Fatal("accepted invalid v2 record")
			}
		})
	}
	duplicate := strings.Replace(string(raw), `"rates": "stoop-rates/1"`, `"rates": "stoop-rates/1", "rates": "stoop-rates/1"`, 1)
	if _, err := DecodeRun([]byte(duplicate)); err == nil {
		t.Fatal("accepted duplicate cost field")
	}
	for name, record := range map[string]string{
		"duplicate cost":       duplicate,
		"duplicate comparison": strings.Replace(string(raw), `"matched": 3`, `"matched": 3, "matched": 3`, 1),
		"duplicate pair":       strings.Replace(string(raw), `"with_ms": 50`, `"with_ms": 50, "with_ms": 50`, 1),
		"duplicate version":    strings.Replace(string(raw), `"v": 2`, `"v": 2, "v": 2`, 1),
		"unknown field":        strings.Replace(string(raw), `"v": 2`, `"v": 2, "label": "private"`, 1),
	} {
		t.Run("presenter "+name, func(t *testing.T) {
			row := strings.Replace(record, "{", `{"branch":null,"workflow":null,`, 1)
			if _, err := dashboardDecodeRow([]byte(row), "private"); err == nil {
				t.Fatal("presenter accepted invalid record")
			}
		})
	}
}

func sampleBreakdown(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../schema/hosted-run-v2-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func marshalBreakdownRun(t *testing.T, rec RunRecord) []byte {
	t.Helper()
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestDecodeRunBreakdown(t *testing.T) {
	for _, legacy := range [][]byte{sample(t), sampleV2(t)} {
		if rec, err := DecodeRun(legacy); err != nil || rec.Breakdown != nil {
			t.Fatalf("legacy record: %+v, %v", rec, err)
		}
	}
	rec, err := DecodeRun(sampleBreakdown(t))
	want := JobOutcomes{Full: 1, Stooped: 1, Mixed: 1, NotLaunched: 2, Other: 2}
	if err != nil || rec.Breakdown == nil || rec.Breakdown.Jobs != want || len(rec.Breakdown.Classes) != 2 ||
		rec.Breakdown.Classes[1] != (RateClass{Class: "namespace-linux-amd64-2x4", USDMicrosPerMinute: 2000, RealizedMS: 60029, USDMicros: 2000}) {
		t.Fatalf("breakdown: %+v, %v", rec.Breakdown, err)
	}
	// Rounding the two fractional amounts together would give 11001.
	if rec.Cost.USDMicros != 11000 || !rec.Breakdown.matchesVisibility("private") ||
		rec.Breakdown.matchesVisibility("public") || !rec.Breakdown.matchesVisibility("internal") {
		t.Fatal("wrong pricing or repository visibility")
	}
	for _, priced := range []bool{true, false} {
		if !priced {
			rec.Breakdown.Classes = []RateClass{}
			rec.Cost.PricedMS, rec.Cost.USDMicros, rec.Cost.UnpricedMS = 0, 0, rec.Savings.RealizedMS
		}
		stored := string(marshalBreakdownRun(t, rec))
		row := strings.Replace(stored, "{", `{"branch":null,"workflow":null,`, 1)
		got, err := dashboardDecodeRow([]byte(row), rec.Mode)
		if err != nil || got.Breakdown == nil || got.Breakdown.Jobs != want ||
			len(got.Breakdown.Classes) != len(rec.Breakdown.Classes) || (!priced && got.Breakdown.Classes != nil) {
			t.Fatalf("presenter (priced %t): %+v, %v", priced, got.Breakdown, err)
		}
	}
}

func TestDecodeRunBreakdownPublishedRates(t *testing.T) {
	raw, err := os.ReadFile("../../schema/hosted-run-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Rates map[string]int64 `json:"stoop-rates/2"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil || len(schema.Rates) != 9 {
		t.Fatalf("published rates: %+v, %v", schema.Rates, err)
	}
	rec, err := DecodeRun(sampleBreakdown(t))
	if err != nil {
		t.Fatal(err)
	}
	for class, listed := range schema.Rates {
		for _, visibility := range []string{"private", "public"} {
			rate := listed
			github := strings.HasPrefix(class, "github-")
			if visibility == "public" && github {
				rate = 0
			}
			rec.Cost.USDMicros = rec.Cost.PricedMS * rate / 60000
			rec.Breakdown.Classes = []RateClass{{Class: class, USDMicrosPerMinute: rate, RealizedMS: rec.Cost.PricedMS, USDMicros: rec.Cost.USDMicros}}
			for _, mode := range []string{"private", "public"} {
				rec.Mode = mode
				got, err := DecodeRun(marshalBreakdownRun(t, rec))
				if mode == "public" && visibility == "private" && github {
					if err == nil {
						t.Fatalf("public report accepted paid %s", class)
					}
					continue
				}
				if err != nil || got.Breakdown == nil || !got.Breakdown.matchesVisibility(visibility) {
					t.Fatalf("%s on %s in %s mode: %v", class, visibility, mode, err)
				}
				if github && got.Breakdown.matchesVisibility("internal") != (visibility == "private") {
					t.Fatalf("wrong internal pricing for %s", class)
				}
			}
		}
	}
}

func TestDecodeRunRejectsInvalidBreakdown(t *testing.T) {
	raw := sampleBreakdown(t)
	for name, mutate := range map[string]func(*RunRecord){
		"historical rates":    func(r *RunRecord) { r.Cost.Rates = "stoop-rates/1" },
		"unknown rates":       func(r *RunRecord) { r.Cost.Rates = "stoop-rates/3" },
		"negative outcomes":   func(r *RunRecord) { r.Breakdown.Jobs.Full, r.Breakdown.Jobs.Other = -1, 4 },
		"too many omissions":  func(r *RunRecord) { r.Breakdown.Jobs.NotLaunched = maxCount + 1 },
		"untracked outcome":   func(r *RunRecord) { r.Totals.Tracked--; r.Totals.Partial++ },
		"full without runs":   func(r *RunRecord) { r.Totals.Ran = 0 },
		"not enough skips":    func(r *RunRecord) { r.Totals.Skipped = 1 },
		"more than jobs":      func(r *RunRecord) { r.Breakdown.Jobs.Other = 4 },
		"unexplained gap":     func(r *RunRecord) { r.Breakdown.Jobs.Other = 1 },
		"planner without job": func(r *RunRecord) { r.Breakdown.Jobs.NotLaunched, r.Breakdown.Jobs.Other = 0, 3 },
		"no classes":          func(r *RunRecord) { r.Breakdown.Classes = nil },
		"free text class":     func(r *RunRecord) { r.Breakdown.Classes[0].Class = "customer-runner" },
		"time sum":            func(r *RunRecord) { r.Breakdown.Classes[0].RealizedMS-- },
		"amount sum":          func(r *RunRecord) { r.Cost.USDMicros++ },
		"rounding":            func(r *RunRecord) { r.Breakdown.Classes[0].USDMicros++; r.Cost.USDMicros++ },
		"missing omission": func(r *RunRecord) {
			r.Breakdown.Jobs.NotLaunched = 0
			r.Savings.PlannerMS, r.Savings.PostLaunchMS = 0, r.Savings.RealizedMS
		},
		"unsorted": func(r *RunRecord) {
			rows := r.Breakdown.Classes
			rows[0], rows[1] = rows[1], rows[0]
		},
		"repeated class": func(r *RunRecord) {
			row := r.Breakdown.Classes[1]
			row.RealizedMS, row.USDMicros = 30000, 1000
			r.Breakdown.Classes[1].RealizedMS, r.Breakdown.Classes[1].USDMicros = 30029, 1000
			r.Breakdown.Classes = append(r.Breakdown.Classes, row)
		},
		"zero time": func(r *RunRecord) {
			r.Breakdown.Classes = append(r.Breakdown.Classes, RateClass{Class: "namespace-linux-amd64-8x16", USDMicrosPerMinute: 8000})
		},
		"wrong published rate": func(r *RunRecord) {
			r.Breakdown.Classes[1].USDMicrosPerMinute, r.Breakdown.Classes[1].USDMicros = 4000, 4001
			r.Cost.USDMicros = 13001
		},
		"mixed GitHub prices": func(r *RunRecord) {
			r.Breakdown.Classes[1] = RateClass{Class: "github-macos", RealizedMS: 60029}
			r.Cost.USDMicros = 9000
		},
	} {
		t.Run(name, func(t *testing.T) {
			var rec RunRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			mutate(&rec)
			if _, err := DecodeRun(marshalBreakdownRun(t, rec)); err == nil {
				t.Fatal("accepted invalid breakdown")
			}
		})
	}
	for name, change := range map[string][2]string{
		"missing job field": {`"full": 1, `, ``},
		"null job field":    {`"full": 1`, `"full": null`},
		"duplicate field":   {`"mixed": 1`, `"mixed": 1, "mixed": 1`},
		"job name":          {`"full": 1`, `"full": 1, "name": "private"`},
		"runner label":      {`"class": "github-linux-x64"`, `"class": "github-linux-x64", "name": "private"`},
		"fractional rate":   {`"usd_micros_per_minute": 6000`, `"usd_micros_per_minute": 6000.5`},
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(string(raw), change[0], change[1], 1)
			if _, err := DecodeRun([]byte(body)); err == nil {
				t.Fatal("accepted malformed breakdown")
			}
		})
	}
	for _, original := range [][]byte{sample(t), sampleV2(t)} {
		body := strings.Replace(string(original), "{", `{"breakdown":null,`, 1)
		if _, err := DecodeRun([]byte(body)); err == nil {
			t.Fatal("accepted null breakdown")
		}
	}
	v1 := strings.Replace(string(sample(t)), "{", `{"breakdown":{"jobs":{"full":0,"stooped":0,"mixed":0,"not_launched":1,"other":2}},`, 1)
	if _, err := DecodeRun([]byte(v1)); err == nil {
		t.Fatal("v1 accepted a breakdown")
	}
}

func TestDecodeRunBadgeSnapshot(t *testing.T) {
	v1, v2 := sample(t), sampleV2(t)
	for _, raw := range [][]byte{v1, v2} {
		rec, err := DecodeRun(raw)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := json.Marshal(rec)
		if err != nil || strings.Contains(string(stored), `"badge_snapshot"`) {
			t.Fatalf("v%d acquired a snapshot field: %v", rec.V, err)
		}
	}
	withSnapshot := func(raw []byte, snapshot string) []byte {
		return []byte(strings.Replace(string(raw), "{", `{"badge_snapshot":`+snapshot+`,`, 1))
	}
	const zero = `{"as_of":1,"jobs":1,"net_saved_ms":0}`
	if _, err := DecodeRun(withSnapshot(v1, zero)); err == nil {
		t.Fatal("v1 accepted a snapshot")
	}
	for wire, want := range map[string]BadgeSnapshot{
		zero: {AsOf: 1, Jobs: 1, NetSavedMS: 0},
		`{"as_of":253402300799,"jobs":9007199254740991,"net_saved_ms":-9007199254740991}`: {AsOf: 253402300799, Jobs: maxSafeInteger, NetSavedMS: -maxSafeInteger},
		`{"as_of":2,"jobs":2,"net_saved_ms":9007199254740991}`:                            {AsOf: 2, Jobs: 2, NetSavedMS: maxSafeInteger},
	} {
		rec, err := DecodeRun(withSnapshot(v2, wire))
		if err != nil || rec.BadgeSnapshot == nil || *rec.BadgeSnapshot != want {
			t.Fatalf("snapshot %s: %+v, %v", wire, rec.BadgeSnapshot, err)
		}
	}
	for name, wire := range map[string]string{
		"null":           `null`,
		"array":          `[]`,
		"missing time":   `{"jobs":1,"net_saved_ms":0}`,
		"missing jobs":   `{"as_of":1,"net_saved_ms":0}`,
		"missing net":    `{"as_of":1,"jobs":1}`,
		"null net":       `{"as_of":1,"jobs":1,"net_saved_ms":null}`,
		"alternate case": `{"as_of":1,"Jobs":1,"net_saved_ms":0}`,
		"unknown field":  `{"as_of":1,"jobs":1,"net_saved_ms":0,"handle":"private"}`,
		"duplicate":      `{"as_of":1,"jobs":1,"jobs":2,"net_saved_ms":0}`,
		"duplicate root": zero + `,"badge_snapshot":` + zero,
		"string time":    `{"as_of":"1","jobs":1,"net_saved_ms":0}`,
		"boolean jobs":   `{"as_of":1,"jobs":true,"net_saved_ms":0}`,
		"fractional net": `{"as_of":1,"jobs":1,"net_saved_ms":-0.5}`,
		"zero time":      `{"as_of":0,"jobs":1,"net_saved_ms":0}`,
		"overflow time":  `{"as_of":253402300800,"jobs":1,"net_saved_ms":0}`,
		"zero jobs":      `{"as_of":1,"jobs":0,"net_saved_ms":0}`,
		"unsafe jobs":    `{"as_of":1,"jobs":9007199254740992,"net_saved_ms":0}`,
		"unsafe net":     `{"as_of":1,"jobs":1,"net_saved_ms":9007199254740992}`,
		"unsafe loss":    `{"as_of":1,"jobs":1,"net_saved_ms":-9007199254740992}`,
		"minimum int64":  `{"as_of":1,"jobs":1,"net_saved_ms":-9223372036854775808}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRun(withSnapshot(v2, wire)); err == nil {
				t.Fatal("accepted invalid badge snapshot")
			}
		})
	}
}

func TestDecodeRunComparisonWithoutCommandDetails(t *testing.T) {
	raw := sampleV2(t)
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["commands"] = nil
	b, _ := json.Marshal(m)
	rec, err := DecodeRun(b)
	if err != nil || rec.Commands != nil || rec.Comparison == nil || rec.Comparison.WithoutMS != 75 {
		t.Fatalf("aggregate-only record: %+v, %v", rec, err)
	}
}

func TestDecodeRunEarlyPartialWork(t *testing.T) {
	raw := sampleV2(t)
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	command := m["commands"].([]interface{})[0].(map[string]interface{})
	command["decision"], command["with_ms"] = "early", 20
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRun(b); err != nil {
		t.Fatalf("valid early pair: %v", err)
	}
}

func TestDecodeRunV2CostOnlyAndV1RejectsPairs(t *testing.T) {
	raw := sampleV2(t)
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "comparison")
	for _, item := range m["commands"].([]interface{}) {
		command := item.(map[string]interface{})
		delete(command, "without_ms")
		delete(command, "with_ms")
	}
	old, _ := json.Marshal(m)
	if rec, err := DecodeRun(old); err != nil || rec.V != 2 || rec.Comparison != nil {
		t.Fatalf("cost-only record: %+v, %v", rec, err)
	}
	m["v"] = 1
	delete(m, "cost")
	command := m["commands"].([]interface{})[0].(map[string]interface{})
	command["without_ms"], command["with_ms"] = 50, 50
	b, _ := json.Marshal(m)
	if _, err := DecodeRun(b); err == nil {
		t.Fatal("v1 accepted comparison pair")
	}
}

func TestDecodeRunNullableCommands(t *testing.T) {
	var m map[string]interface{}
	if err := json.Unmarshal(sample(t), &m); err != nil {
		t.Fatal(err)
	}
	m["commands"] = nil
	b, _ := json.Marshal(m)
	rec, err := DecodeRun(b)
	if err != nil || rec.Commands != nil {
		t.Fatalf("nullable commands: %+v %v", rec.Commands, err)
	}
}
