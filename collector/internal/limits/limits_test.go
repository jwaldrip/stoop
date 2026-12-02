package limits

import (
	"testing"
	"time"
)

func TestIndependentBucketsAndRefill(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(func() time.Time { return now })
	for range 300 {
		if !l.Report() {
			t.Fatal("report bucket exhausted early")
		}
	}
	if l.Report() {
		t.Fatal("report bucket exceeded")
	}
	for range 30 {
		if !l.Auth() {
			t.Fatal("auth bucket exhausted early")
		}
	}
	if l.Auth() {
		t.Fatal("auth bucket exceeded")
	}
	if !l.Read() {
		t.Fatal("read bucket not independent")
	}
	now = now.Add(time.Minute)
	if !l.Report() || !l.Auth() {
		t.Fatal("buckets did not refill")
	}
}
