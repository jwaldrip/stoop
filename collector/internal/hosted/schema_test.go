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
