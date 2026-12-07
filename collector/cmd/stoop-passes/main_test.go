package main

import (
	"testing"

	"github.com/jwaldrip/stoop/collector/internal/passes"
)

func TestRepositoryQuotas(t *testing.T) {
	got, err := parseRepositories(`{"1278135054":null,"1461965814":2147483648}`)
	if err != nil || got["1278135054"] != passes.RepoQuota || got["1461965814"] != 2147483648 {
		t.Fatalf("quotas=%v err=%v", got, err)
	}
	for _, raw := range []string{`{}`, `{"0":null}`, `{"01":null}`, `{"123":0}`, `{"123":-1}`, `{"123":1.5}`, `{"123":9223372036854775808}`, `{"123":null,"123":null}`, `{"123":null} trailing`, `[]`} {
		if _, err := parseRepositories(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
