package limits

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestAuthWaitsForOutstandingVerification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(nil)
		for range 30 {
			if !l.Auth(t.Context()) {
				t.Fatal("early refusal")
			}
		}
		done := make(chan bool, 1)
		go func() { done <- l.Auth(t.Context()) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("pending verifications treated as failures")
		}
		l.FinishAuth(true)
		if !<-done {
			t.Fatal("verified request did not release capacity")
		}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { done <- l.Auth(ctx) }()
		synctest.Wait()
		cancel()
		if <-done {
			t.Fatal("canceled waiter admitted")
		}
		go func() { done <- l.Auth(t.Context()) }()
		synctest.Wait()
		for range 30 {
			l.FinishAuth(false)
		}
		if <-done {
			t.Fatal("failed verifications refunded")
		}
	})
}

func TestServiceAuthWaitsForInflightAndHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		l := New(func() time.Time { return now })
		for range 60 {
			if !l.ServiceAuth(t.Context()) {
				t.Fatal("service authentication refused early")
			}
		}
		now = now.Add(time.Minute)
		done := make(chan bool, 1)
		ctx, cancel := context.WithCancel(t.Context())
		go func() { done <- l.ServiceAuth(ctx) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("exceeded service concurrency limit")
		}
		cancel()
		if <-done {
			t.Fatal("canceled service waiter admitted")
		}
		go func() { done <- l.ServiceAuth(t.Context()) }()
		synctest.Wait()
		l.FinishServiceAuth()
		if !<-done {
			t.Fatal("service completion did not release concurrency")
		}
		for range 60 {
			l.FinishServiceAuth()
		}
	})
}

func TestIndependentBucketsAndRefill(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(func() time.Time { return now })
	buckets := []struct {
		name  string
		limit int
		take  func() bool
	}{
		{"auth", 30, func() bool {
			if !l.Auth(t.Context()) {
				return false
			}
			l.FinishAuth(false)
			return true
		}},
		{"service auth", 60, func() bool {
			if !l.ServiceAuth(t.Context()) {
				return false
			}
			l.FinishServiceAuth()
			return true
		}},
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
