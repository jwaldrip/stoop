package totals

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/jwaldrip/stoop/collector/internal/schema"
	"github.com/jwaldrip/stoop/collector/internal/store"
	firestorestore "github.com/jwaldrip/stoop/collector/internal/store/firestore"
)

// fakeRow is one stored job as the fake server sees it.
type fakeRow struct {
	day, source, pkey string
	c                 schema.Counters
}

func rowsOf(jobs []store.Job) []fakeRow {
	rows := make([]fakeRow, len(jobs))
	for i, j := range jobs {
		rows[i] = fakeRow{day: j.Day, source: string(j.Source), pkey: j.PKey, c: j.Counters}
	}
	return rows
}

func (r fakeRow) text(field string) (string, bool) {
	switch field {
	case "source":
		return r.source, true
	case "pkey":
		return r.pkey, true
	case "day":
		return r.day, true
	}
	return "", false
}

func (r fakeRow) number(field string) (int64, bool) {
	switch field {
	case "checks":
		return r.c.Checks, true
	case "skipped":
		return r.c.Skipped, true
	case "skipped_unknown":
		return r.c.SkippedUnknown, true
	case "saved_ms":
		return r.c.SavedMS, true
	case "overhead_ms":
		return r.c.OverheadMS, true
	case "inputs_checked":
		return r.c.InputsChecked, true
	}
	return 0, false
}

// fakeReads is what the fake server was asked since the last take.
type fakeReads struct {
	lookups int // BatchGetDocuments: one per project read
	queries int // RunQuery: the two maxima Aggregate reads per chunk
	commits int
	begins  []*firestorepb.BeginTransactionRequest
	aggs    []*firestorepb.RunAggregationQueryRequest
}

// fakeFirestore is an in-process Firestore server that answers the reads a
// badge and Aggregate make: a project lookup, counts and sums over the jobs it
// holds, and (always empty) maxima. It evaluates only the filters those reads
// send and refuses any other, so a query that selects more than intended
// returns an error instead of a plausible number. It records every request,
// listens on loopback and keeps nothing between tests.
type fakeFirestore struct {
	firestorepb.UnimplementedFirestoreServer
	mu       sync.Mutex
	rows     []fakeRow
	projects map[string]bool
	failAggs error
	reads    fakeReads
}

// startFakeFirestore serves rows and projects and returns a Store on a client
// that talks to it.
func startFakeFirestore(t *testing.T, rows []fakeRow, projects ...string) (*firestorestore.Store, *fakeFirestore) {
	t.Helper()
	fake := &fakeFirestore{rows: rows, projects: map[string]bool{}}
	for _, id := range projects {
		fake.projects[id] = true
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	firestorepb.RegisterFirestoreServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	client, err := firestore.NewClient(context.Background(), "stoop-fake", option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return firestorestore.New(client), fake
}

// take returns the requests since the last take and starts counting again.
func (f *fakeFirestore) take() fakeReads {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.reads
	f.reads = fakeReads{}
	return out
}

// failAggregations makes every aggregation query answer err; nil stops it.
func (f *fakeFirestore) failAggregations(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAggs = err
}

func (f *fakeFirestore) BeginTransaction(_ context.Context, req *firestorepb.BeginTransactionRequest) (*firestorepb.BeginTransactionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads.begins = append(f.reads.begins, req)
	return &firestorepb.BeginTransactionResponse{Transaction: []byte(fmt.Sprintf("transaction-%d", len(f.reads.begins)))}, nil
}

func (f *fakeFirestore) Commit(context.Context, *firestorepb.CommitRequest) (*firestorepb.CommitResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads.commits++
	return &firestorepb.CommitResponse{}, nil
}

// zeroOf returns a pointer to a zero value of what p points to. It lets the
// fake fill the timestamps of a found document without importing protobuf,
// which collector/go.mod lists only as an indirect requirement. A zero
// timestamp is the Unix epoch, which the client accepts.
func zeroOf[T any](*T) *T { return new(T) }

func (f *fakeFirestore) BatchGetDocuments(req *firestorepb.BatchGetDocumentsRequest, stream firestorepb.Firestore_BatchGetDocumentsServer) error {
	f.mu.Lock()
	f.reads.lookups++
	f.mu.Unlock()
	const marker = "/documents/projects/"
	for _, name := range req.GetDocuments() {
		reply := &firestorepb.BatchGetDocumentsResponse{Result: &firestorepb.BatchGetDocumentsResponse_Missing{Missing: name}}
		if i := strings.LastIndex(name, marker); i >= 0 && f.projects[name[i+len(marker):]] {
			doc := &firestorepb.Document{Name: name}
			doc.CreateTime, doc.UpdateTime = zeroOf(doc.CreateTime), zeroOf(doc.UpdateTime)
			reply.Result = &firestorepb.BatchGetDocumentsResponse_Found{Found: doc}
		}
		if err := stream.Send(reply); err != nil {
			return err
		}
	}
	return nil
}

// RunQuery answers with no documents: Aggregate's maxima then read as zero.
func (f *fakeFirestore) RunQuery(*firestorepb.RunQueryRequest, firestorepb.Firestore_RunQueryServer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads.queries++
	return nil
}

func (f *fakeFirestore) RunAggregationQuery(req *firestorepb.RunAggregationQueryRequest, stream firestorepb.Firestore_RunAggregationQueryServer) error {
	f.mu.Lock()
	f.reads.aggs = append(f.reads.aggs, req)
	fail := f.failAggs
	f.mu.Unlock()
	if fail != nil {
		return fail
	}
	query := req.GetStructuredAggregationQuery()
	var matched []fakeRow
	for _, row := range f.rows {
		ok, err := rowMatches(row, query.GetStructuredQuery().GetWhere())
		if err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if ok {
			matched = append(matched, row)
		}
	}
	fields := map[string]*firestorepb.Value{}
	for _, aggregation := range query.GetAggregations() {
		var n int64
		switch {
		case aggregation.GetCount() != nil:
			n = int64(len(matched))
		case aggregation.GetSum() != nil:
			name := aggregation.GetSum().GetField().GetFieldPath()
			for _, row := range matched {
				value, ok := row.number(name)
				if !ok {
					return status.Errorf(codes.InvalidArgument, "fake cannot sum %q", name)
				}
				n += value
			}
		default:
			return status.Error(codes.InvalidArgument, "fake answers count and sum only")
		}
		fields[aggregation.GetAlias()] = &firestorepb.Value{ValueType: &firestorepb.Value_IntegerValue{IntegerValue: n}}
	}
	return stream.Send(&firestorepb.RunAggregationQueryResponse{Result: &firestorepb.AggregationResult{AggregateFields: fields}})
}

// rowMatches evaluates the filters the collector's job queries use: AND of
// source == s, pkey == p, day in [...] and skipped > n.
func rowMatches(row fakeRow, filter *firestorepb.StructuredQuery_Filter) (bool, error) {
	if filter == nil {
		return false, errors.New("fake refuses a query with no filter: it would select every job")
	}
	if composite := filter.GetCompositeFilter(); composite != nil {
		if composite.GetOp() != firestorepb.StructuredQuery_CompositeFilter_AND {
			return false, errors.New("fake supports AND filters only")
		}
		for _, sub := range composite.GetFilters() {
			if ok, err := rowMatches(row, sub); err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	field := filter.GetFieldFilter()
	if field == nil {
		return false, errors.New("fake supports field filters only")
	}
	name := field.GetField().GetFieldPath()
	switch field.GetOp() {
	case firestorepb.StructuredQuery_FieldFilter_EQUAL:
		got, ok := row.text(name)
		if !ok {
			return false, fmt.Errorf("fake cannot compare %q", name)
		}
		return got == field.GetValue().GetStringValue(), nil
	case firestorepb.StructuredQuery_FieldFilter_IN:
		got, ok := row.text(name)
		if !ok {
			return false, fmt.Errorf("fake cannot compare %q", name)
		}
		for _, value := range field.GetValue().GetArrayValue().GetValues() {
			if value.GetStringValue() == got {
				return true, nil
			}
		}
		return false, nil
	case firestorepb.StructuredQuery_FieldFilter_GREATER_THAN:
		got, ok := row.number(name)
		if !ok {
			return false, fmt.Errorf("fake cannot compare %q", name)
		}
		return got > field.GetValue().GetIntegerValue(), nil
	}
	return false, fmt.Errorf("fake does not support operator %s", field.GetOp())
}

func describeValue(v *firestorepb.Value) string {
	switch t := v.GetValueType().(type) {
	case *firestorepb.Value_StringValue:
		return strconv.Quote(t.StringValue)
	case *firestorepb.Value_IntegerValue:
		return strconv.FormatInt(t.IntegerValue, 10)
	case *firestorepb.Value_BooleanValue:
		return strconv.FormatBool(t.BooleanValue)
	case *firestorepb.Value_ArrayValue:
		parts := make([]string, len(t.ArrayValue.GetValues()))
		for i, item := range t.ArrayValue.GetValues() {
			parts[i] = describeValue(item)
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	return "?"
}

func describeFilter(filter *firestorepb.StructuredQuery_Filter) string {
	if composite := filter.GetCompositeFilter(); composite != nil {
		parts := make([]string, len(composite.GetFilters()))
		for i, sub := range composite.GetFilters() {
			parts[i] = describeFilter(sub)
		}
		return composite.GetOp().String() + "(" + strings.Join(parts, ", ") + ")"
	}
	if field := filter.GetFieldFilter(); field != nil {
		return field.GetField().GetFieldPath() + " " + field.GetOp().String() + " " + describeValue(field.GetValue())
	}
	return "(none)"
}

// describeQuery renders what an aggregation request selects and computes, so
// that two requests can be compared and a difference read in a failure.
func describeQuery(req *firestorepb.RunAggregationQueryRequest) string {
	query := req.GetStructuredAggregationQuery()
	parts := make([]string, len(query.GetAggregations()))
	for i, a := range query.GetAggregations() {
		switch {
		case a.GetCount() != nil:
			parts[i] = a.GetAlias() + "=count"
		case a.GetSum() != nil:
			parts[i] = a.GetAlias() + "=sum(" + a.GetSum().GetField().GetFieldPath() + ")"
		default:
			parts[i] = a.GetAlias() + "=?"
		}
	}
	return describeFilter(query.GetStructuredQuery().GetWhere()) + " -> " + strings.Join(parts, " ")
}

// requestDays returns the days a request's day filter lists.
func requestDays(req *firestorepb.RunAggregationQueryRequest) []string {
	var out []string
	var walk func(*firestorepb.StructuredQuery_Filter)
	walk = func(filter *firestorepb.StructuredQuery_Filter) {
		for _, sub := range filter.GetCompositeFilter().GetFilters() {
			walk(sub)
		}
		if field := filter.GetFieldFilter(); field.GetField().GetFieldPath() == "day" {
			for _, value := range field.GetValue().GetArrayValue().GetValues() {
				out = append(out, value.GetStringValue())
			}
		}
	}
	walk(req.GetStructuredAggregationQuery().GetStructuredQuery().GetWhere())
	return out
}
