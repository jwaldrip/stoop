package badge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoldenCases(t *testing.T) {
	b, err := os.ReadFile("cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Kind string
		NetMS      *int64 `json:"net_ms"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := SVG(tc.Kind, tc.NetMS)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("golden", tc.Name+".svg"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("golden mismatch")
			}
			lower := strings.ToLower(string(got))
			for _, bad := range []string{"href", "<script", "@font-face", "url("} {
				if strings.Contains(lower, bad) {
					t.Fatalf("unsafe SVG")
				}
			}
		})
	}
}
func TestWidthTableParity(t *testing.T) {
	b, err := os.ReadFile("spec.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Widths map[string]int `json:"width_table_tenths"`
	}
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	for c := range 128 {
		character := string(rune(c))
		got, err := width(character)
		want, ok := spec.Widths[character]
		if ok && (err != nil || got != want) {
			t.Fatalf("width %q", character)
		}
		if !ok && err == nil {
			t.Fatalf("unsupported %q", character)
		}
	}
	if _, err := SVG("bad", nil); err == nil {
		t.Fatal("unknown kind accepted")
	}
}
