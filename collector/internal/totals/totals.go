package totals

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/badge"
	"github.com/jwaldrip/stoop/collector/internal/store"
)

var ErrRate = errors.New("read rate limit")

const maxSafe int64 = 9_007_199_254_740_991
const cacheLife = 10 * time.Minute

var maxBound = big.NewInt(maxSafe)
var minBound = big.NewInt(-maxSafe)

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
type Response struct {
	V      int    `json:"v"`
	AsOf   string `json:"as_of"`
	Last30 Window `json:"last_30_days"`
	Since  Window `json:"since_launch"`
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

type entry struct {
	id      string
	expires time.Time
	result  Badge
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
	store        store.Store
	now          func() time.Time
	mu           sync.Mutex
	totals       []byte
	totalsUntil  time.Time
	badges       map[string]*list.Element
	lru          *list.List
	totalFlight  *flight[[]byte]
	badgeFlights map[string]*flight[Badge]
	gate         chan struct{}
}

func New(s store.Store, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{store: s, now: now, badges: map[string]*list.Element{}, lru: list.New(), badgeFlights: map[string]*flight[Badge]{}, gate: make(chan struct{}, 4)}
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

func (s *Service) Totals(ctx context.Context, allow func() bool) ([]byte, error) {
	s.mu.Lock()
	now := s.now().UTC()
	if now.Before(s.totalsUntil) && s.totals != nil {
		value := s.totals
		s.mu.Unlock()
		return value, nil
	}
	if f := s.totalFlight; f != nil {
		s.mu.Unlock()
		return await(ctx, f)
	}
	if !allow() {
		s.mu.Unlock()
		return nil, ErrRate
	}
	f := &flight[[]byte]{done: make(chan struct{})}
	s.totalFlight = f
	s.mu.Unlock()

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
	if err == nil {
		s.totals, s.totalsUntil = f.value, now.Add(cacheLife)
	}
	s.totalFlight = nil
	close(f.done)
	s.mu.Unlock()
	return f.value, f.err
}

func (s *Service) Badge(ctx context.Context, id string, allow func() bool) (Badge, error) {
	s.mu.Lock()
	now := s.now().UTC()
	if e := s.badges[id]; e != nil {
		item := e.Value.(*entry)
		if now.Before(item.expires) {
			s.lru.MoveToFront(e)
			value := item.result
			s.mu.Unlock()
			return value, nil
		}
		s.lru.Remove(e)
		delete(s.badges, id)
	}
	if f := s.badgeFlights[id]; f != nil {
		s.mu.Unlock()
		return await(ctx, f)
	}
	if !allow() {
		s.mu.Unlock()
		return Badge{}, ErrRate
	}
	f := &flight[Badge]{done: make(chan struct{})}
	s.badgeFlights[id] = f
	s.mu.Unlock()

	err := s.withGate(ctx, func() error {
		var err error
		f.value, err = s.computeBadge(ctx, id, now)
		return err
	})
	s.mu.Lock()
	f.err = err
	if err == nil {
		e := s.lru.PushFront(&entry{id: id, expires: now.Add(cacheLife), result: f.value})
		s.badges[id] = e
		if s.lru.Len() > 10_000 {
			old := s.lru.Back()
			delete(s.badges, old.Value.(*entry).id)
			s.lru.Remove(old)
		}
	}
	delete(s.badgeFlights, id)
	close(f.done)
	s.mu.Unlock()
	return f.value, f.err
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
	window := ci.window(from, to, nil, &dev)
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

func (s *Service) computeTotals(ctx context.Context, now time.Time) (Response, error) {
	today := midnight(now)
	// A request admitted just before the 48-hour boundary may still be committing.
	liveDays := 3
	if now.Before(today.Add(time.Minute)) {
		liveDays = 4
	}
	foldThrough := today.AddDate(0, 0, -liveDays)
	to := date(today)
	from := date(today.AddDate(0, 0, -29))
	ciLaunch, devLaunch, err := s.store.Launch(ctx)
	if err != nil {
		return Response{}, err
	}
	stored, err := s.store.Days(ctx)
	if err != nil {
		return Response{}, err
	}
	existing := map[string]bool{}
	for _, d := range stored {
		existing[d.Date] = true
	}
	start := ciLaunch
	if start == "" || (devLaunch != "" && devLaunch < start) {
		start = devLaunch
	}
	if start != "" {
		first, err := time.Parse("2006-01-02", start)
		if err != nil {
			return Response{}, store.ErrBadDoc
		}
		cut := today.AddDate(0, 0, -34)
		if first.Before(cut) {
			first = cut
		}
		last := foldThrough
		for d := first; !d.After(last); d = d.AddDate(0, 0, 1) {
			day := date(d)
			if existing[day] {
				continue
			}
			var folded store.Day
			folded.Date = day
			if ciLaunch != "" && day >= ciLaunch {
				folded.CI, err = s.store.Aggregate(ctx, store.Filter{Established: true, Source: store.CI, Days: []string{day}})
				if err != nil {
					return Response{}, err
				}
			}
			if devLaunch != "" && day >= devLaunch {
				a, e := s.store.Aggregate(ctx, store.Filter{Established: true, Source: store.Developer, Days: []string{day}})
				if e != nil {
					return Response{}, e
				}
				folded.Dev = a.Counters
			}
			if err = s.store.CreateDay(ctx, folded); err != nil && !errors.Is(err, store.ErrExists) {
				return Response{}, err
			}
		}
		stored, err = s.store.Days(ctx)
		if err != nil {
			return Response{}, err
		}
	}
	var lastCI, lastDev, allCI, allDev accumulator
	for _, d := range stored {
		if d.Date > date(foldThrough) {
			continue
		}
		if err = allCI.add(d.CI); err != nil {
			return Response{}, err
		}
		if err = allDev.add(store.Agg{Counters: d.Dev}); err != nil {
			return Response{}, err
		}
		if d.Date >= from {
			if err = lastCI.add(d.CI); err != nil {
				return Response{}, err
			}
			if err = lastDev.add(store.Agg{Counters: d.Dev}); err != nil {
				return Response{}, err
			}
		}
	}
	for _, part := range []struct {
		source    store.Source
		last, all *accumulator
	}{{store.CI, &lastCI, &allCI}, {store.Developer, &lastDev, &allDev}} {
		a, e := s.store.Aggregate(ctx, store.Filter{Established: true, Source: part.source, Days: days(today, liveDays)})
		if e != nil {
			return Response{}, e
		}
		if e = part.last.add(a); e != nil {
			return Response{}, e
		}
		if e = part.all.add(a); e != nil {
			return Response{}, e
		}
	}
	projects, err := s.store.ProjectsSince(ctx, from)
	if err != nil {
		return Response{}, err
	}
	if projects > maxSafe {
		projects = maxSafe
	}
	if projects < 0 {
		return Response{}, store.ErrBadDoc
	}
	if ciLaunch == "" {
		ciLaunch = to
	}
	return Response{V: 1, AsOf: now.Format(time.RFC3339), Last30: lastCI.window(from, to, &projects, &lastDev), Since: allCI.window(ciLaunch, to, nil, &allDev)}, nil
}
