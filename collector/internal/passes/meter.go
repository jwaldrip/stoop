package passes

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// Limits are one tenant's allowances. A zero field keeps the tenant's default:
// an operator sets a tenant's own in tenants/<key>.plan.
type Limits struct {
	QuotaBytes         int64 `firestore:"quota_bytes,omitempty"` // Upload bytes over ten UTC dates.
	RequestsPerSecond  int   `firestore:"requests_per_second,omitempty"`
	Burst              int   `firestore:"burst,omitempty"`
	DailyOperations    int64 `firestore:"daily_operations,omitempty"` // Work units per UTC date.
	DailyDownloadBytes int64 `firestore:"daily_download_bytes,omitempty"`
	MaxAgeDays         int   `firestore:"max_age_days,omitempty"` // Days an object may be kept.
}

func (l Limits) with(plan *Limits) Limits {
	if plan == nil {
		return l
	}
	set := func(to *int64, from int64) {
		if from > 0 {
			*to = from
		}
	}
	setInt := func(to *int, from int) {
		if from > 0 {
			*to = from
		}
	}
	set(&l.QuotaBytes, plan.QuotaBytes)
	setInt(&l.RequestsPerSecond, plan.RequestsPerSecond)
	setInt(&l.Burst, plan.Burst)
	set(&l.DailyOperations, plan.DailyOperations)
	set(&l.DailyDownloadBytes, plan.DailyDownloadBytes)
	setInt(&l.MaxAgeDays, plan.MaxAgeDays)
	return l
}

// Work units price what a request costs the service, one unit being about one
// datastore document read.
const (
	requestUnits      = 6  // The managed request itself and its metering.
	writeUnits        = 3  // One document write, plus one per KiB committed.
	objectReadUnits   = 2  // One object metadata or content read.
	objectChangeUnits = 17 // One object create, copy or metadata change.
)

// Tally counts one tenant's use on one UTC date.
type Tally struct {
	Requests      int64 `firestore:"requests"`
	Operations    int64 `firestore:"operations"`
	UploadBytes   int64 `firestore:"upload_bytes"`
	DownloadBytes int64 `firestore:"download_bytes"` // Signed reads and response bodies.
	// Stored is the change in stored bytes, by the date after which the
	// bucket may delete them.
	Stored map[string]int64 `firestore:"-"`
}

func (t *Tally) add(more Tally) {
	t.Requests += more.Requests
	t.Operations += more.Operations
	t.UploadBytes += more.UploadBytes
	t.DownloadBytes += more.DownloadBytes
	for day, size := range more.Stored {
		if t.Stored == nil {
			t.Stored = map[string]int64{}
		}
		t.Stored[day] += size
	}
}

// Owner is the provider account that a tenant's signed tokens name.
type Owner struct{ Provider, Issuer, ID string }

const (
	poolTenant = "" // The ledger all pooled tenants share.
	cacheFor   = time.Minute
	flushEvery = 5 * time.Second
)

type ledger struct{ tenant, day string }

type account struct {
	used   Tally // Written use of the ledger's date.
	plan   *Limits
	owner  string // The owner id the tenant's record holds or will hold.
	loaded time.Time
}

// Meter counts each tenant's use and refuses what its limits do not cover. It
// keeps counts in memory and writes them in batches, so another instance sees
// them up to a minute late.
type Meter struct {
	Client *firestore.Client
	// Open limits each tenant that open admission let in without a plan.
	Open Limits
	// Pool holds the daily ceilings all of those tenants share.
	Pool Limits
	Now  func() time.Time

	io       sync.Mutex // Orders ledger reads against writes.
	mu       sync.Mutex // Guards what follows.
	accounts map[ledger]*account
	pending  map[ledger]*Tally
	writing  map[ledger]*Tally
	owners   map[string]Owner
	flushed  time.Time
}

func (m *Meter) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// terms is one admitted request's tenant and limits.
type terms struct {
	meter  *Meter
	tenant string
	day    string
	pooled bool // Open admission let the tenant in and it has no plan.
	limits Limits
}

type termsKey struct{}

func termsFrom(ctx context.Context) *terms {
	t, _ := ctx.Value(termsKey{}).(*terms)
	return t
}

func (m *Meter) usageRef(l ledger) *firestore.DocumentRef {
	base := m.Client.Collection("admission").Doc("open")
	if l.tenant != poolTenant {
		base = m.Client.Collection("tenants").Doc(l.tenant)
	}
	return base.Collection("usage").Doc(l.day)
}

// load returns l's account, reading it again once it is a minute old.
func (m *Meter) load(ctx context.Context, l ledger) (account, error) {
	now := m.now()
	m.mu.Lock()
	if a := m.accounts[l]; a != nil && now.Sub(a.loaded) < cacheFor {
		defer m.mu.Unlock()
		return *a, nil
	}
	m.mu.Unlock()
	m.io.Lock()
	defer m.io.Unlock()
	refs := []*firestore.DocumentRef{m.usageRef(l)}
	if l.tenant != poolTenant {
		refs = append(refs, m.Client.Collection("tenants").Doc(l.tenant))
	}
	docs, err := m.Client.GetAll(ctx, refs)
	if err != nil {
		return account{}, err
	}
	a := account{loaded: now}
	if docs[0].Exists() {
		if err := docs[0].DataTo(&a.used); err != nil {
			return account{}, err
		}
	}
	if len(docs) > 1 && docs[1].Exists() {
		var record tenantRecord
		if err := docs[1].DataTo(&record); err != nil {
			return account{}, err
		}
		a.plan, a.owner = record.Plan, record.OwnerID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accounts == nil {
		m.accounts = map[ledger]*account{}
	}
	for old := range m.accounts {
		if old.day < l.day {
			delete(m.accounts, old)
		}
	}
	m.accounts[l] = &a
	return a, nil
}

// use is l's written and unwritten use. The caller holds mu.
func (m *Meter) use(l ledger) Tally {
	var total Tally
	if a := m.accounts[l]; a != nil {
		total = a.used
		total.Stored = nil
	}
	for _, unwritten := range []map[ledger]*Tally{m.pending, m.writing} {
		if t := unwritten[l]; t != nil {
			total.Operations += t.Operations
			total.DownloadBytes += t.DownloadBytes
		}
	}
	return total
}

// count adds to l's unwritten use. The caller holds mu.
func (m *Meter) count(l ledger, more Tally) {
	if m.pending == nil {
		m.pending = map[ledger]*Tally{}
	}
	if m.pending[l] == nil {
		m.pending[l] = &Tally{}
	}
	m.pending[l].add(more)
}

func (m *Meter) record(t *terms, more Tally) {
	m.count(ledger{t.tenant, t.day}, more)
	if t.pooled {
		more.Stored = nil
		m.count(ledger{poolTenant, t.day}, more)
	}
}

// name queues tenant's owner to be written. The caller holds mu.
func (m *Meter) name(tenant string, owner Owner) {
	if m.owners == nil {
		m.owners = map[string]Owner{}
	}
	m.owners[tenant] = owner
}

// spent reports whether use has reached a ceiling. A contradiction may go a
// tenth past one, so that a full day cannot keep a disputed pass in use.
func spent(use Tally, limits Limits, veto bool) bool {
	ceiling := func(limit int64) int64 {
		if veto {
			return limit + limit/10
		}
		return limit
	}
	return (limits.DailyOperations > 0 && use.Operations >= ceiling(limits.DailyOperations)) ||
		(limits.DailyDownloadBytes > 0 && use.DownloadBytes >= ceiling(limits.DailyDownloadBytes))
}

// Admit counts one request of tenant. open marks a tenant that only open
// admission lets in. It returns the context that charges the request's work to
// the tenant and the tenant's limits, or false when today's are spent.
func (m *Meter) Admit(ctx context.Context, tenant string, open bool, owner Owner, veto bool) (context.Context, Limits, bool, error) {
	day := m.now().Format(time.DateOnly)
	mine, err := m.load(ctx, ledger{tenant, day})
	if err != nil {
		return ctx, Limits{}, false, err
	}
	t := &terms{meter: m, tenant: tenant, day: day, pooled: open && mine.plan == nil}
	if open {
		t.limits = m.Open
	}
	t.limits = t.limits.with(mine.plan)
	if t.pooled {
		if _, err := m.load(ctx, ledger{poolTenant, day}); err != nil {
			return ctx, Limits{}, false, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// A transferred project's tokens name its new owner.
	if owner.ID != "" && owner.ID != mine.owner {
		m.name(tenant, owner)
		if a := m.accounts[ledger{tenant, day}]; a != nil {
			a.owner = owner.ID
		}
	}
	if spent(m.use(ledger{tenant, day}), t.limits, veto) || (t.pooled && spent(m.use(ledger{poolTenant, day}), m.Pool, veto)) {
		m.count(ledger{tenant, day}, Tally{Requests: 1})
		return ctx, t.limits, false, nil
	}
	m.record(t, Tally{Requests: 1, Operations: requestUnits})
	return context.WithValue(ctx, termsKey{}, t), t.limits, true, nil
}

// charge counts work done for the request that ctx carries.
func charge(ctx context.Context, more Tally) {
	if t := termsFrom(ctx); t != nil {
		t.meter.mu.Lock()
		defer t.meter.mu.Unlock()
		t.meter.record(t, more)
	}
}

// chargeDownload counts a signed read of size bytes, or reports false when the
// day's bytes of the tenant or of the pool cannot cover it.
func chargeDownload(ctx context.Context, size int64) bool {
	t := termsFrom(ctx)
	if t == nil {
		return true
	}
	m := t.meter
	m.mu.Lock()
	defer m.mu.Unlock()
	fits := func(l ledger, limit int64) bool {
		return limit <= 0 || size <= limit-m.use(l).DownloadBytes
	}
	if !fits(ledger{t.tenant, t.day}, t.limits.DailyDownloadBytes) || (t.pooled && !fits(ledger{poolTenant, t.day}, m.Pool.DailyDownloadBytes)) {
		return false
	}
	m.record(t, Tally{DownloadBytes: size})
	return true
}

// FlushDue writes unwritten use when the last write is old enough. A managed
// instance has CPU only while it serves, so requests drive the writes.
func (m *Meter) FlushDue() {
	m.mu.Lock()
	due := len(m.pending) > 0 && m.now().Sub(m.flushed) >= flushEvery
	if due {
		m.flushed = m.now()
	}
	m.mu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = m.Flush(ctx) // Unwritten use stays pending.
}

// ledgersPerWrite keeps one commit, of at most two writes a ledger and one a
// tenant, within the datastore's limit.
const ledgersPerWrite = 150

// Flush writes all unwritten use.
func (m *Meter) Flush(ctx context.Context) error {
	m.io.Lock()
	defer m.io.Unlock()
	m.mu.Lock()
	m.writing, m.pending = m.pending, nil
	owners := m.owners
	m.owners = nil
	ledgers := make([]ledger, 0, len(m.writing))
	for l := range m.writing {
		ledgers = append(ledgers, l)
	}
	m.mu.Unlock()
	var failed error
	for group := range slices.Chunk(ledgers, ledgersPerWrite) {
		err := m.write(ctx, group, owners)
		m.mu.Lock()
		for _, l := range group {
			more := *m.writing[l]
			delete(m.writing, l)
			if err != nil {
				m.count(l, more)
				if owner, ok := owners[l.tenant]; ok {
					m.name(l.tenant, owner)
				}
				continue
			}
			if a := m.accounts[l]; a != nil {
				a.used.add(more)
				a.used.Stored = nil
			}
		}
		m.mu.Unlock()
		if err != nil {
			failed = err
		}
	}
	return failed
}

func (m *Meter) write(ctx context.Context, group []ledger, owners map[string]Owner) error {
	return m.Client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		for _, l := range group {
			t := m.writing[l]
			if err := tx.Set(m.usageRef(l), map[string]any{
				"requests": firestore.Increment(t.Requests), "operations": firestore.Increment(t.Operations),
				"upload_bytes": firestore.Increment(t.UploadBytes), "download_bytes": firestore.Increment(t.DownloadBytes),
			}, firestore.MergeAll); err != nil {
				return err
			}
			if len(t.Stored) > 0 {
				days := map[string]any{}
				for day, size := range t.Stored {
					days[day] = firestore.Increment(size)
				}
				ref := m.Client.Collection("tenants").Doc(l.tenant).Collection("usage").Doc("stored")
				if err := tx.Set(ref, map[string]any{"days": days}, firestore.MergeAll); err != nil {
					return err
				}
			}
			if owner, ok := owners[l.tenant]; ok {
				if err := tx.Set(m.Client.Collection("tenants").Doc(l.tenant), map[string]any{
					"provider": owner.Provider, "issuer": owner.Issuer, "owner_id": owner.ID,
				}, firestore.MergeAll); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// countedStream charges one unit for each document a datastore stream returns.
type countedStream struct{ grpc.ClientStream }

func (s countedStream) RecvMsg(message any) error {
	err := s.ClientStream.RecvMsg(message)
	if err == nil {
		charge(s.Context(), Tally{Operations: 1})
	}
	return err
}

func countUnary(ctx context.Context, method string, request, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	units := int64(1)
	if commit, ok := request.(*firestorepb.CommitRequest); ok {
		units = int64(writeUnits*len(commit.Writes) + proto.Size(commit)/1024)
	}
	charge(ctx, Tally{Operations: units})
	return invoker(ctx, method, request, reply, cc, opts...)
}

func countStream(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	stream, err := streamer(ctx, desc, cc, method, opts...)
	if err != nil || termsFrom(ctx) == nil {
		return stream, err
	}
	return countedStream{stream}, nil
}

// DatastoreMeter is the dial options that charge datastore work to the request
// that asked for it.
func DatastoreMeter() []grpc.DialOption {
	return []grpc.DialOption{grpc.WithChainUnaryInterceptor(countUnary), grpc.WithChainStreamInterceptor(countStream)}
}

// ClientOptions is DatastoreMeter for a datastore client.
func ClientOptions() []option.ClientOption {
	var options []option.ClientOption
	for _, dial := range DatastoreMeter() {
		options = append(options, option.WithGRPCDialOption(dial))
	}
	return options
}

// meteredWriter counts the response body it passes on.
type meteredWriter struct {
	http.ResponseWriter
	size int64
}

func (w *meteredWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.size += int64(n)
	return n, err
}
