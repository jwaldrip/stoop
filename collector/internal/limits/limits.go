package limits

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
	limit  float64
}
type Limiter struct {
	mu                   sync.Mutex
	reports, auth, reads bucket
	now                  func() time.Time
}

func New(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	t := now()
	return &Limiter{now: now, reports: bucket{300, t, 300}, auth: bucket{30, t, 30}, reads: bucket{300, t, 300}}
}
func (l *Limiter) take(b *bucket) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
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
func (l *Limiter) Report() bool { return l.take(&l.reports) }
func (l *Limiter) Auth() bool   { return l.take(&l.auth) }
func (l *Limiter) Read() bool   { return l.take(&l.reads) }
