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
	maxSafe      int64 = 9_007_199_254_740_991
	countTimeout       = 2500 * time.Millisecond
	retryAfter         = time.Minute
	MaxWait            = 2 * countTimeout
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
type Timed struct {
	Jobs       int64 `json:"jobs"`
	Checks     int64 `json:"checks"`
	SavedMS    int64 `json:"saved_ms"`
	OverheadMS int64 `json:"overhead_ms"`
	NetSavedMS int64 `json:"net_saved_ms"`
	BaselineMS int64 `json:"baseline_ms"`
}

type Work struct {
	Jobs       int64 `json:"jobs"`
	BaselineMS int64 `json:"baseline_ms"`
	WorkMS     int64 `json:"work_ms"`
}

// Planned is present only on Reports' combined reading. Its time is already
// included in saved_ms and net_saved_ms, never in the job or timing counters.
type Planned struct {
	From    string `json:"from"`
	SavedMS int64  `json:"saved_ms"`
}

type Window struct {
	From         string `json:"from"`
	To           string `json:"to"`
	Projects     *int64 `json:"projects,omitempty"`
	Jobs         int64  `json:"jobs"`
	JobsSkipping int64  `json:"jobs_skipping"`
	Metrics
	Developer Metrics  `json:"developer"`
	Timed     *Timed   `json:"timed,omitempty"`
	Work      *Work    `json:"work,omitempty"`
	Planned   *Planned `json:"planned,omitempty"`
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

// Badge caches the public image and its authenticated snapshot together.
// A zero snapshot means there is no reportable aggregate.
type Badge struct {
	SVG      []byte
	Snapshot BadgeSnapshot
}

type BadgeSnapshot struct {
	AsOf       int64 `json:"as_of"`
	Jobs       int64 `json:"jobs"`
	NetSavedMS int64 `json:"net_saved_ms"`
}

type accumulator struct {
	sums             [8]big.Int
	timed            [5]big.Int
	work             [3]big.Int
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
	if !store.ValidTimed(v.Timed, v) {
		return store.ErrBadDoc
	}
	for i, n := range []int64{v.Timed.Jobs, v.Timed.Checks, v.Timed.SavedMS, v.Timed.OverheadMS, v.Timed.BaselineMS} {
		value.SetInt64(n)
		a.timed[i].Add(&a.timed[i], &value)
		if a.timed[i].Cmp(maxBound) > 0 {
			return store.ErrBadDoc
		}
	}
	for i, n := range []int64{v.Timed.Work.Jobs, v.Timed.Work.BaselineMS, v.Timed.Work.WorkMS} {
		value.SetInt64(n)
		a.work[i].Add(&a.work[i], &value)
		if a.work[i].Cmp(maxBound) > 0 {
			return store.ErrBadDoc
		}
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

func (a *accumulator) timing() *Timed {
	var net big.Int
	net.Sub(&a.timed[2], &a.timed[3])
	return &Timed{Jobs: clamp(&a.timed[0]), Checks: clamp(&a.timed[1]), SavedMS: clamp(&a.timed[2]), OverheadMS: clamp(&a.timed[3]), NetSavedMS: clamp(&net), BaselineMS: clamp(&a.timed[4])}
}

func (a *accumulator) workTiming() *Work {
	return &Work{Jobs: clamp(&a.work[0]), BaselineMS: clamp(&a.work[1]), WorkMS: clamp(&a.work[2])}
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

type badgeEntry struct {
	value   Badge
	err     error
	expires time.Time
	order   uint64
	running *flight[Badge]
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

type fresh[T any] struct {
	running, next *flight[T]
	retryAt       time.Time
}

type Service struct {
	store    store.Store
	now      func() time.Time
	mu       sync.Mutex
	denied   map[string]struct{}
	totals   fresh[[]byte]
	badges   map[string]*badgeEntry
	sequence uint64
	gate     chan struct{}
}

func New(s store.Store, now func() time.Time, denied []string) *Service {
	if now == nil {
		now = time.Now
	}
	set := make(map[string]struct{}, len(denied))
	for _, handle := range denied {
		set[handle] = struct{}{}
	}
	return &Service{store: s, now: now, denied: set, badges: make(map[string]*badgeEntry), gate: make(chan struct{}, 4)}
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

// join never joins a running count: it may have read before this caller arrived.
// A single pending wave is shared until it starts.
func join[T any](ctx context.Context, s *Service, state *fresh[T], readsAccepted bool, allow func() bool, count func(context.Context, time.Time) (T, error)) (T, error) {
	var zero T
	if !readsAccepted {
		return zero, ErrDisabled
	}
	s.mu.Lock()
	if f := state.next; f != nil {
		s.mu.Unlock()
		return await(ctx, f)
	}
	if state.running == nil && s.now().UTC().Before(state.retryAt) {
		s.mu.Unlock()
		return zero, store.ErrUnavailable
	}
	if !allow() {
		s.mu.Unlock()
		return zero, ErrRate
	}
	f := &flight[T]{done: make(chan struct{})}
	if state.running == nil {
		state.running = f
		go drive(s, state, f, count)
	} else {
		state.next = f
	}
	s.mu.Unlock()
	return await(ctx, f)
}

func drive[T any](s *Service, state *fresh[T], f *flight[T], count func(context.Context, time.Time) (T, error)) {
	ctx, cancel := context.WithTimeout(context.Background(), countTimeout)
	defer cancel()
	value, err := func() (value T, err error) {
		defer func() {
			if recover() != nil {
				err = store.ErrUnavailable
			}
		}()
		return count(ctx, s.now().UTC())
	}()

	s.mu.Lock()
	f.value, f.err = value, err
	close(f.done)
	if err != nil {
		state.retryAt = s.now().UTC().Add(retryAfter)
	}
	state.running, state.next = state.next, nil
	if next := state.running; next != nil {
		if err != nil {
			next.err = store.ErrUnavailable
			close(next.done)
			state.running = nil
		} else {
			go drive(s, state, next, count)
		}
	}
	s.mu.Unlock()
}

func (s *Service) Totals(ctx context.Context, readsAccepted bool, allow func() bool) ([]byte, error) {
	return join(ctx, s, &s.totals, readsAccepted, allow, s.countTotals)
}

func (s *Service) countTotals(ctx context.Context, now time.Time) ([]byte, error) {
	var payload []byte
	err := s.withGate(ctx, func() error {
		result, err := s.computeTotals(ctx, now)
		if err != nil {
			return err
		}
		// ProjectsSince uses the latest reporting day. If midnight fell between
		// the jobs and project queries, count both in the new UTC window.
		if fresh := s.now().UTC(); date(fresh) > result.Last30.To {
			result, err = s.computeTotals(ctx, fresh)
			if err != nil {
				return err
			}
		}
		payload, err = json.Marshal(result)
		if err != nil {
			return store.ErrBadDoc
		}
		return nil
	})
	return payload, err
}

const maxBadgeEntries = 4096

func emptyBadge() (Badge, error) { return renderBadge(store.Sums{}, 0) }

func (s *Service) Badge(ctx context.Context, id string, readsAccepted bool, allow func() bool) (Badge, error) {
	if allow == nil {
		return Badge{}, ErrRate
	}
	return s.badge(ctx, id, readsAccepted, allow)
}

// ClaimSnapshot shares the public badge cache. The caller must first verify
// repository ownership; authenticated refreshes spend no public read tokens.
func (s *Service) ClaimSnapshot(ctx context.Context, id string, readsAccepted bool) (BadgeSnapshot, error) {
	result, err := s.badge(ctx, id, readsAccepted, nil)
	return result.Snapshot, err
}

func (s *Service) badge(ctx context.Context, id string, readsAccepted bool, allowPublicRefresh func() bool) (Badge, error) {
	if !readsAccepted {
		return Badge{}, ErrDisabled
	}
	if err := ctx.Err(); err != nil {
		return Badge{}, err
	}
	if _, denied := s.denied[id]; denied {
		return emptyBadge()
	}
	s.mu.Lock()
	now := s.now().UTC()
	entry := s.badges[id]
	if entry != nil {
		if entry.running != nil {
			f := entry.running
			s.mu.Unlock()
			return await(ctx, f)
		}
		if now.Before(entry.expires) {
			value, err := entry.value, entry.err
			s.mu.Unlock()
			return value, err
		}
	}
	if allowPublicRefresh != nil && !allowPublicRefresh() {
		s.mu.Unlock()
		return Badge{}, ErrRate
	}
	if entry == nil {
		if len(s.badges) >= maxBadgeEntries {
			var oldestID string
			var oldest *badgeEntry
			for key, candidate := range s.badges {
				if candidate.running != nil {
					continue
				}
				if !now.Before(candidate.expires) {
					delete(s.badges, key)
					continue
				}
				if oldest == nil || candidate.order < oldest.order {
					oldestID, oldest = key, candidate
				}
			}
			if len(s.badges) >= maxBadgeEntries {
				if oldest == nil {
					s.mu.Unlock()
					return Badge{}, ErrRate
				}
				delete(s.badges, oldestID)
			}
		}
		entry = &badgeEntry{}
		s.badges[id] = entry
	}
	s.sequence++
	entry.order = s.sequence
	f := &flight[Badge]{done: make(chan struct{})}
	entry.running = f
	go s.driveBadge(id, entry, f)
	s.mu.Unlock()
	return await(ctx, f)
}

func (s *Service) driveBadge(id string, entry *badgeEntry, f *flight[Badge]) {
	ctx, cancel := context.WithTimeout(context.Background(), countTimeout)
	defer cancel()
	var value Badge
	err := s.withGate(ctx, func() error {
		exists, err := s.store.HasProject(ctx, id)
		if err != nil {
			return err
		}
		if !exists {
			value, err = emptyBadge()
		} else {
			value, err = s.computeBadge(ctx, id)
		}
		return err
	})
	s.mu.Lock()
	entry.value, entry.err = value, err
	entry.expires = s.now().UTC().Add(retryAfter)
	entry.running = nil
	f.value, f.err = value, err
	close(f.done)
	s.mu.Unlock()
}

// computeBadge reads the badge's three numbers for one project in a single
// store call: its CI jobs over the last 30 UTC days.
func (s *Service) computeBadge(ctx context.Context, id string) (Badge, error) {
	// Sample after the gate and project lookup. The same instant dates the
	// aggregate and selects its last UTC day, even across midnight.
	now := s.now().UTC()
	sums, err := s.store.Sums(ctx, store.Filter{PKey: id, Source: store.CI, Days: days(midnight(now), 30)})
	if err != nil {
		return Badge{}, err
	}
	return renderBadge(sums, now.Unix())
}

// renderBadge shows the net saved time of a project's CI jobs once any have
// reported, and "no reports yet" before that. Like accumulator.metrics, it takes
// the net from the unclamped sums and clamps it afterwards.
func renderBadge(v store.Sums, asOf int64) (Badge, error) {
	if v.Jobs < 0 || v.SavedMS < 0 || v.OverheadMS < 0 {
		return Badge{}, store.ErrBadDoc
	}
	var snapshot BadgeSnapshot
	var net *int64
	if v.Jobs > 0 {
		var saved, overhead, diff big.Int
		saved.SetInt64(v.SavedMS)
		overhead.SetInt64(v.OverheadMS)
		value := clamp(diff.Sub(&saved, &overhead))
		net = &value
		// The wire count must be exact and the Unix date must fit through year 9999.
		if v.Jobs <= maxSafe && asOf > 0 && asOf <= 253_402_300_799 {
			snapshot = BadgeSnapshot{AsOf: asOf, Jobs: v.Jobs, NetSavedMS: value}
		}
	}
	svg, err := badge.SVG("ci", net)
	if err != nil {
		return Badge{}, store.ErrBadDoc
	}
	return Badge{SVG: svg, Snapshot: snapshot}, nil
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
				value, err := s.store.Aggregate(ctx, store.Filter{Source: source, Days: selected})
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
				d.CI, err = s.store.Aggregate(ctx, store.Filter{Source: store.CI, Days: []string{next}})
				if err != nil {
					return Response{}, err
				}
			}
			if devLaunch != "" && next >= devLaunch {
				value, err := s.store.Aggregate(ctx, store.Filter{Source: store.Developer, Days: []string{next}})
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
					value, err := s.store.Aggregate(ctx, store.Filter{Source: part.source, Days: rangeDays})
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
				value, err := s.store.Aggregate(ctx, store.Filter{Source: part.source, Days: rangeDays})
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
	lastWindow := lastCI.window(from, to, &projects, &lastDev)
	lastWindow.Timed = lastCI.timing()
	lastWindow.Work = lastCI.workTiming()
	since := SinceWindow{Window: allCI.window(start, to, nil, &allDev), Complete: cp.Unverified == 0 && pending == 0, CompleteFrom: completeFrom, UnverifiedDays: cp.Unverified, PendingDays: pending}
	since.Timed = allCI.timing()
	since.Work = allCI.workTiming()
	return Response{V: 1, AsOf: now.Format(time.RFC3339), Last30: lastWindow, Since: since}, nil
}
