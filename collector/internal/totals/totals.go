package totals

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

var (
	ErrRate     = errors.New("read rate limit")
	ErrDisabled = errors.New("reads disabled")
)

const (
	maxSafe   int64 = 9_007_199_254_740_991
	cacheLife       = 10 * time.Minute
)

var (
	maxBound = big.NewInt(maxSafe)
	minBound = big.NewInt(-maxSafe)
)

type Metrics struct {
	Checks            int64 `json:"checks"`
	Skipped           int64 `json:"skipped"`
	SkippedUnknown    int64 `json:"skipped_unknown"`
	SavedMS           int64 `json:"saved_ms"`
	OverheadMS        int64 `json:"overhead_ms"`
	NetSavedMS        int64 `json:"net_saved_ms"`
	LargestSavedMS    int64 `json:"largest_saved_ms"`
	LongestUnchangedS int64 `json:"longest_unchanged_s"`
	InputsChecked     int64 `json:"inputs_checked"`
}
type Window struct {
	From         string `json:"from"`
	To           string `json:"to"`
	Projects     *int64 `json:"projects,omitempty"`
	Jobs         int64  `json:"jobs"`
	JobsSkipping int64  `json:"jobs_skipping"`
	Metrics
	Developer Metrics `json:"developer"`
}
type SinceWindow struct {
	Window
	Complete       bool   `json:"complete"`
	CompleteFrom   string `json:"complete_from"`
	UnverifiedDays int64  `json:"unverified_days"`
	PendingDays    int64  `json:"pending_days"`
}
type Response struct {
	V      int         `json:"v"`
	AsOf   string      `json:"as_of"`
	Last30 Window      `json:"last_30_days"`
	Since  SinceWindow `json:"since_launch"`
}
type badgeResponse struct {
	V      int    `json:"v"`
	AsOf   string `json:"as_of"`
	Last30 Window `json:"last_30_days"`
}
type Badge struct{ JSON, SVG []byte }

type accumulator struct {
	sums             [8]big.Int
	largest, longest int64
}

func (a *accumulator) add(v store.Agg) error {
	c := v.Counters
	nums := []int64{v.Jobs, v.JobsSkipping, c.Checks, c.Skipped, c.SkippedUnknown, c.SavedMS, c.OverheadMS, c.InputsChecked}
	var value big.Int
	for i, n := range nums {
		if n < 0 {
			return store.ErrBadDoc
		}
		value.SetInt64(n)
		a.sums[i].Add(&a.sums[i], &value)
	}
	if c.LargestSavedMS < 0 || c.LongestUnchangedS < 0 {
		return store.ErrBadDoc
	}
	if c.LargestSavedMS > a.largest {
		a.largest = c.LargestSavedMS
	}
	if c.LongestUnchangedS > a.longest {
		a.longest = c.LongestUnchangedS
	}
	return nil
}

func clamp(v *big.Int) int64 {
	if v.Cmp(maxBound) > 0 {
		return maxSafe
	}
	if v.Cmp(minBound) < 0 {
		return -maxSafe
	}
	return v.Int64()
}

func (a *accumulator) metrics() Metrics {
	var net big.Int
	net.Sub(&a.sums[5], &a.sums[6])
	return Metrics{Checks: clamp(&a.sums[2]), Skipped: clamp(&a.sums[3]), SkippedUnknown: clamp(&a.sums[4]), SavedMS: clamp(&a.sums[5]), OverheadMS: clamp(&a.sums[6]), NetSavedMS: clamp(&net), LargestSavedMS: min(a.largest, maxSafe), LongestUnchangedS: min(a.longest, maxSafe), InputsChecked: clamp(&a.sums[7])}
}

func (a *accumulator) window(from, to string, projects *int64, dev *accumulator) Window {
	return Window{From: from, To: to, Projects: projects, Jobs: clamp(&a.sums[0]), JobsSkipping: clamp(&a.sums[1]), Metrics: a.metrics(), Developer: dev.metrics()}
}

func date(t time.Time) string { return t.UTC().Format("2006-01-02") }
func midnight(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func days(today time.Time, n int) []string {
	out := make([]string, n)
	for i := range n {
		out[i] = date(today.AddDate(0, 0, i-n+1))
	}
	return out
}

type badgeSnapshot struct {
	badges map[string]Badge
	empty  Badge
}

type flight[T any] struct {
	done  chan struct{}
	value T
	err   error
}

func await[T any](ctx context.Context, f *flight[T]) (T, error) {
	select {
	case <-f.done:
		return f.value, f.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

type Service struct {
	store             store.Store
	now               func() time.Time
	mu                sync.Mutex
	totals            []byte
	totalsUntil       time.Time
	nextTotalsAttempt time.Time
	handles           []string
	badges            badgeSnapshot
	badgesUntil       time.Time
	nextBadgeAttempt  time.Time
	totalFlight       *flight[[]byte]
	badgeFlight       *flight[badgeSnapshot]
	gate              chan struct{}
}

func New(s store.Store, now func() time.Time, handles []string) *Service {
	if now == nil {
		now = time.Now
	}
	if len(handles) > 4 {
		panic("too many badge handles")
	}
	seen := make(map[string]struct{}, len(handles))
	for _, handle := range handles {
		if handle == "" {
			panic("empty badge handle")
		}
		if _, exists := seen[handle]; exists {
			panic("duplicate badge handle")
		}
		seen[handle] = struct{}{}
	}
	return &Service{store: s, now: now, handles: append([]string(nil), handles...), gate: make(chan struct{}, 4)}
}

func (s *Service) acquire(ctx context.Context) error {
	select {
	case s.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) withGate(ctx context.Context, fn func() error) (err error) {
	if err = s.acquire(ctx); err != nil {
		return err
	}
	defer func() {
		<-s.gate
		if recover() != nil {
			err = store.ErrUnavailable
		}
	}()
	return fn()
}

func (s *Service) Totals(ctx context.Context, readsAccepted bool, allow func() bool) ([]byte, error) {
	s.mu.Lock()
	now := s.now().UTC()
	if now.Before(s.totalsUntil) && s.totals != nil {
		value := s.totals
		s.mu.Unlock()
		return value, nil
	}
	if !readsAccepted {
		s.mu.Unlock()
		return nil, ErrDisabled
	}
	if f := s.totalFlight; f != nil {
		s.mu.Unlock()
		return await(ctx, f)
	}
	if now.Before(s.nextTotalsAttempt) {
		s.mu.Unlock()
		return nil, store.ErrUnavailable
	}
	if !allow() {
		s.mu.Unlock()
		return nil, ErrRate
	}
	f := &flight[[]byte]{done: make(chan struct{})}
	s.totalFlight = f
	s.mu.Unlock()
	go s.refreshTotals(f)
	return await(ctx, f)
}

func (s *Service) refreshTotals(f *flight[[]byte]) {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	now := s.now().UTC()
	err := s.withGate(ctx, func() error {
		result, err := s.computeTotals(ctx, now)
		if err != nil {
			return err
		}
		f.value, err = json.Marshal(result)
		if err != nil {
			return store.ErrBadDoc
		}
		return nil
	})
	s.mu.Lock()
	f.err = err
	s.nextTotalsAttempt = s.now().UTC().Add(time.Minute)
	if err == nil {
		s.totals, s.totalsUntil = f.value, s.now().UTC().Add(cacheLife)
	}
	s.totalFlight = nil
	close(f.done)
	s.mu.Unlock()
}

func (snapshot badgeSnapshot) badge(id string) Badge {
	if value, ok := snapshot.badges[id]; ok {
		return value
	}
	return snapshot.empty
}

func (s *Service) Badge(ctx context.Context, id string, readsAccepted bool, allow func() bool) (Badge, error) {
	s.mu.Lock()
	now := s.now().UTC()
	if now.Before(s.badgesUntil) {
		value := s.badges.badge(id)
		s.mu.Unlock()
		return value, nil
	}
	if !readsAccepted {
		s.mu.Unlock()
		return Badge{}, ErrDisabled
	}
	f := s.badgeFlight
	if f == nil {
		if now.Before(s.nextBadgeAttempt) {
			s.mu.Unlock()
			return Badge{}, store.ErrUnavailable
		}
		if !allow() {
			s.mu.Unlock()
			return Badge{}, ErrRate
		}
		f = &flight[badgeSnapshot]{done: make(chan struct{})}
		s.badgeFlight = f
		go s.refreshBadge(f, now)
	}
	s.mu.Unlock()
	snapshot, err := await(ctx, f)
	if err != nil {
		return Badge{}, err
	}
	return snapshot.badge(id), nil
}

func (s *Service) refreshBadge(f *flight[badgeSnapshot], now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var snapshot badgeSnapshot
	err := func() (err error) {
		defer func() {
			if recover() != nil {
				err = store.ErrUnavailable
			}
		}()
		var ci, dev accumulator
		snapshot.empty, err = renderBadge(ci.window(date(midnight(now).AddDate(0, 0, -29)), date(midnight(now)), nil, &dev), now)
		if err != nil {
			return err
		}
		snapshot.badges = make(map[string]Badge, len(s.handles))
		for _, handle := range s.handles {
			value, err := s.computeBadge(ctx, handle, now)
			if err != nil {
				return err
			}
			snapshot.badges[handle] = value
		}
		return nil
	}()
	s.mu.Lock()
	f.err = err
	if err == nil {
		f.value = snapshot
		s.badges, s.badgesUntil = snapshot, now.Add(cacheLife)
	} else {
		s.nextBadgeAttempt = s.now().UTC().Add(time.Minute)
	}
	s.badgeFlight = nil
	close(f.done)
	s.mu.Unlock()
}

func (s *Service) computeBadge(ctx context.Context, id string, now time.Time) (Badge, error) {
	today := midnight(now)
	from := date(today.AddDate(0, 0, -29))
	to := date(today)
	var ci, dev accumulator
	for _, part := range []struct {
		source store.Source
		target *accumulator
	}{{store.CI, &ci}, {store.Developer, &dev}} {
		agg, err := s.store.Aggregate(ctx, store.Filter{PKey: id, Source: part.source, Days: days(today, 30)})
		if err != nil {
			return Badge{}, err
		}
		if err = part.target.add(agg); err != nil {
			return Badge{}, err
		}
	}
	return renderBadge(ci.window(from, to, nil, &dev), now)
}

func renderBadge(window Window, now time.Time) (Badge, error) {
	payload, err := json.Marshal(badgeResponse{V: 1, AsOf: now.Format(time.RFC3339), Last30: window})
	if err != nil {
		return Badge{}, store.ErrBadDoc
	}
	var net *int64
	if window.Jobs > 0 {
		value := window.NetSavedMS
		net = &value
	}
	svg, err := badge.SVG("ci", net)
	if err != nil {
		return Badge{}, store.ErrBadDoc
	}
	return Badge{JSON: payload, SVG: svg}, nil
}

func dayAfter(value string) (string, error) {
	if !store.ValidDate(value) {
		return "", store.ErrBadDoc
	}
	day, _ := time.Parse("2006-01-02", value)
	return date(day.AddDate(0, 0, 1)), nil
}

func dateRange(from, to string) ([]string, error) {
	if !store.ValidRange(from, to) {
		return nil, store.ErrBadDoc
	}
	first, _ := time.Parse("2006-01-02", from)
	last, _ := time.Parse("2006-01-02", to)
	result := make([]string, 0, 30)
	for d := first; !d.After(last); d = d.AddDate(0, 0, 1) {
		result = append(result, date(d))
	}
	return result, nil
}

func (s *Service) computeTotals(ctx context.Context, now time.Time) (Response, error) {
	ciLaunch, devLaunch, err := s.store.Launch(ctx)
	if err != nil {
		return Response{}, err
	}
	cp, exists, err := s.store.Checkpoint(ctx)
	if err != nil {
		return Response{}, err
	}
	if fresh := s.now().UTC(); fresh.After(now) {
		now = fresh
	}
	today := midnight(now)
	to := date(today)
	from := date(today.AddDate(0, 0, -29))
	last := date(today.AddDate(0, 0, -3))
	if now.Before(today.Add(time.Minute)) {
		last = date(today.AddDate(0, 0, -4))
	}
	for _, launch := range []string{ciLaunch, devLaunch} {
		if launch != "" && (!store.ValidDate(launch) || launch > to) {
			return Response{}, store.ErrBadDoc
		}
	}
	start, err := store.EarliestLaunch(ciLaunch, devLaunch)
	if err != nil {
		return Response{}, err
	}
	if exists && (!store.ValidCheckpoint(cp, start) || cp.Through > last) {
		return Response{}, store.ErrBadDoc
	}
	if !exists && start != "" {
		startDay, _ := time.Parse("2006-01-02", start)
		through := date(startDay.AddDate(0, 0, -1))
		if through > last {
			through = last
		}
		cp, err = store.Init(ctx, s.store, through)
		if err != nil && !errors.Is(err, store.ErrExists) {
			return Response{}, err
		}
		exists = true
	}
	safe := date(midnight(now.Add(time.Minute)).AddDate(0, 0, -(store.JobTTLDays - 1)))
	safeDay, _ := time.Parse("2006-01-02", safe)
	lateEnd := date(safeDay.AddDate(0, 0, -1))
	if exists && cp.Through < lateEnd {
		first, err := dayAfter(cp.Through)
		if err != nil {
			return Response{}, err
		}
		var found [2]string
		earliest := ""
		for i, part := range []struct {
			source store.Source
			launch string
		}{{store.CI, ciLaunch}, {store.Developer, devLaunch}} {
			if part.launch == "" {
				continue
			}
			lo := first
			if lo < part.launch {
				lo = part.launch
			}
			if lo > lateEnd {
				continue
			}
			day, ok, err := s.store.FirstDay(ctx, part.source, lo, lateEnd)
			if err != nil {
				return Response{}, err
			}
			if !ok {
				continue
			}
			if !store.ValidDate(day) || day < lo || day > lateEnd {
				day = lo
			}
			found[i] = day
			if earliest == "" || day < earliest {
				earliest = day
			}
		}
		var d store.Day
		var advanceFrom string
		if earliest == "" {
			d.Date = lateEnd
			advanceFrom, err = dayAfter(lateEnd)
			if err != nil {
				return Response{}, err
			}
		} else {
			begin, _ := time.Parse("2006-01-02", earliest)
			d.Date = date(begin.AddDate(0, 0, 1))
			if d.Date > lateEnd {
				d.Date = lateEnd
			}
			advanceFrom = earliest
			for i, source := range []store.Source{store.CI, store.Developer} {
				if found[i] == "" || found[i] > d.Date {
					continue
				}
				selected, err := dateRange(found[i], d.Date)
				if err != nil {
					return Response{}, err
				}
				value, err := s.store.Aggregate(ctx, store.Filter{Established: true, Source: source, Days: selected})
				if err != nil {
					return Response{}, err
				}
				if source == store.CI {
					d.CI = value
				} else {
					d.Dev = value.Counters
				}
			}
		}
		cp, err = store.Advance(ctx, s.store, advanceFrom, d, lateEnd)
		if err != nil && !errors.Is(err, store.ErrExists) && !errors.Is(err, store.ErrOutOfOrder) {
			return Response{}, err
		}
	} else if exists {
		for range 2 {
			next, err := dayAfter(cp.Through)
			if err != nil {
				return Response{}, err
			}
			if next > last {
				break
			}
			d := store.Day{Date: next}
			if ciLaunch != "" && next >= ciLaunch {
				d.CI, err = s.store.Aggregate(ctx, store.Filter{Established: true, Source: store.CI, Days: []string{next}})
				if err != nil {
					return Response{}, err
				}
			}
			if devLaunch != "" && next >= devLaunch {
				value, err := s.store.Aggregate(ctx, store.Filter{Established: true, Source: store.Developer, Days: []string{next}})
				if err != nil {
					return Response{}, err
				}
				d.Dev = value.Counters
			}
			cp, err = store.Fold(ctx, s.store, d)
			if err != nil && !errors.Is(err, store.ErrExists) {
				return Response{}, err
			}
		}
	}
	var lastCI, lastDev, allCI, allDev accumulator
	if exists {
		if err = allCI.add(cp.CI); err != nil {
			return Response{}, err
		}
		if err = allDev.add(store.Agg{Counters: cp.Dev}); err != nil {
			return Response{}, err
		}
		if cp.Through >= from {
			windowDays, err := s.store.Days(ctx, from, cp.Through)
			if err != nil {
				return Response{}, err
			}
			for _, d := range windowDays {
				if err = lastCI.add(d.CI); err != nil {
					return Response{}, err
				}
				if err = lastDev.add(store.Agg{Counters: d.Dev}); err != nil {
					return Response{}, err
				}
			}
		}
		liveStart, err := dayAfter(cp.Through)
		if err != nil {
			return Response{}, err
		}
		if liveStart < safe {
			liveStart = safe
		}
		for _, part := range []struct {
			source    store.Source
			launch    string
			last, all *accumulator
		}{
			{store.CI, ciLaunch, &lastCI, &allCI}, {store.Developer, devLaunch, &lastDev, &allDev},
		} {
			if part.launch == "" {
				continue
			}
			partStart := liveStart
			if partStart < part.launch {
				partStart = part.launch
			}
			if partStart < from {
				end := date(today.AddDate(0, 0, -30))
				if partStart <= end {
					rangeDays, err := dateRange(partStart, end)
					if err != nil {
						return Response{}, err
					}
					value, err := s.store.Aggregate(ctx, store.Filter{Established: true, Source: part.source, Days: rangeDays})
					if err != nil {
						return Response{}, err
					}
					if err = part.all.add(value); err != nil {
						return Response{}, err
					}
				}
				partStart = from
			}
			if partStart <= to {
				rangeDays, err := dateRange(partStart, to)
				if err != nil {
					return Response{}, err
				}
				value, err := s.store.Aggregate(ctx, store.Filter{Established: true, Source: part.source, Days: rangeDays})
				if err != nil {
					return Response{}, err
				}
				if err = part.last.add(value); err != nil {
					return Response{}, err
				}
				if err = part.all.add(value); err != nil {
					return Response{}, err
				}
			}
		}
	}
	projects, err := s.store.ProjectsSince(ctx, from)
	if err != nil {
		return Response{}, err
	}
	if projects < 0 {
		return Response{}, store.ErrBadDoc
	}
	if projects > maxSafe {
		projects = maxSafe
	}
	if start == "" {
		start = to
	}
	if exists && !store.ValidCheckpoint(cp, start) {
		return Response{}, store.ErrBadDoc
	}
	var pending int64
	if exists && cp.Through < lateEnd {
		first, err := dayAfter(cp.Through)
		if err != nil {
			return Response{}, err
		}
		if first < start {
			first = start
		}
		if first <= lateEnd {
			a, _ := time.Parse("2006-01-02", first)
			b, _ := time.Parse("2006-01-02", lateEnd)
			pending = (b.Unix()-a.Unix())/86400 + 1
		}
	}
	completeFrom := start
	gapEnd := cp.UnverifiedThrough
	if pending > 0 {
		gapEnd = lateEnd
	}
	if gapEnd != "" {
		completeFrom, err = dayAfter(gapEnd)
		if err != nil {
			return Response{}, err
		}
		if completeFrom < start {
			completeFrom = start
		}
	}
	since := SinceWindow{Window: allCI.window(start, to, nil, &allDev), Complete: cp.Unverified == 0 && pending == 0, CompleteFrom: completeFrom, UnverifiedDays: cp.Unverified, PendingDays: pending}
	return Response{V: 1, AsOf: now.Format(time.RFC3339), Last30: lastCI.window(from, to, &projects, &lastDev), Since: since}, nil
}
