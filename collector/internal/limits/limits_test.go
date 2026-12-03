package limits

import (
	"testing"
	"time"
)

func TestIndependentBucketsAndRefill(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(func() time.Time { return now })
	buckets := []struct {
		name  string
		limit int
		take  func() bool
	}{
		{"report", 300, l.Report},
		{"auth", 30, l.Auth},
		{"claim", 30, l.Claim},
		{"delete", 30, l.Delete},
		{"badge", 300, l.Badge},
		{"totals", 300, l.Totals},
	}
	for _, b := range buckets {
		for range b.limit {
			if !b.take() {
				t.Fatalf("%s bucket exhausted early", b.name)
			}
		}
		if b.take() {
			t.Fatalf("%s bucket exceeded", b.name)
		}
	}
	now = now.Add(time.Minute)
	for _, b := range buckets {
		if !b.take() {
			t.Fatalf("%s bucket did not refill", b.name)
		}
	}
}
