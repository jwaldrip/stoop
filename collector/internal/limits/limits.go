package limits

import (
	"context"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
	limit  float64
}
type Limiter struct {
	mu                           sync.Mutex
	auth, delete, badges, totals bucket
	now                          func() time.Time
	pending                      int
	changed                      chan struct{}
}

func New(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	t := now()
	return &Limiter{
		now:    now,
		auth:   bucket{30, t, 30},
		delete: bucket{30, t, 30},
		badges: bucket{300, t, 300},
		totals: bucket{300, t, 300},
	}
}

func (l *Limiter) take(b *bucket) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.takeLocked(b)
}

func (l *Limiter) takeLocked(b *bucket) bool {
	now := l.now()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.limit / 60
		if b.tokens > b.limit {
			b.tokens = b.limit
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Reserve before verification, but do not count another in-flight check as
// a failed login. If all remaining capacity is reserved, wait for a verdict.
func (l *Limiter) Auth(ctx context.Context) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ctx.Err() == nil {
		if l.takeLocked(&l.auth) {
			l.pending++
			return true
		}
		if l.pending == 0 {
			return false
		}
		if l.changed == nil {
			l.changed = make(chan struct{})
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		l.mu.Lock()
	}
	return false
}

func (l *Limiter) FinishAuth(verified bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending--
	if verified {
		l.auth.tokens = min(l.auth.tokens+1, l.auth.limit)
	}
	if l.changed != nil && (verified || l.pending == 0) {
		close(l.changed)
		l.changed = nil
	}
}
func (l *Limiter) Delete() bool { return l.take(&l.delete) }
func (l *Limiter) Badge() bool  { return l.take(&l.badges) }
func (l *Limiter) Totals() bool { return l.take(&l.totals) }
