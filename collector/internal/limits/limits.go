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
	mu                                           sync.Mutex
	reports, auth, claim, delete, badges, totals bucket
	now                                          func() time.Time
}

func New(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	t := now()
	return &Limiter{
		now:     now,
		reports: bucket{300, t, 300},
		auth:    bucket{30, t, 30},
		claim:   bucket{30, t, 30},
		delete:  bucket{30, t, 30},
		badges:  bucket{300, t, 300},
		totals:  bucket{300, t, 300},
	}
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
func (l *Limiter) Claim() bool  { return l.take(&l.claim) }
func (l *Limiter) Delete() bool { return l.take(&l.delete) }
func (l *Limiter) Badge() bool  { return l.take(&l.badges) }
func (l *Limiter) Totals() bool { return l.take(&l.totals) }
