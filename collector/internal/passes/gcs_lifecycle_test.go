package passes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"github.com/zeebo/blake3"
)

const testObjects = "/storage/v1/b/passes-test/o/"

type gcsExchange struct {
	request string
	status  int
	body    string
	check   func(*http.Request)
}

// Exercise the SDK's actual JSON metadata and XML download requests. The
// storage emulator ignores metageneration preconditions and drops CustomTime
// on rewrite, so have the loopback endpoint check those requests directly.
func lifecycleGCS(t *testing.T, steps ...gcsExchange) *GCS {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		request := r.Method + " " + r.URL.Path
		if i >= len(steps) || request != steps[i].request {
			t.Errorf("unexpected request %d: %s", i, request)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		step := steps[i]
		if step.check != nil {
			step.check(r)
		}
		w.WriteHeader(step.status)
		fmt.Fprint(w, step.body)
	}))
	t.Cleanup(func() {
		server.Close()
		if n := int(calls.Load()); n != len(steps) {
			t.Errorf("sent %d requests, want %d", n, len(steps))
		}
	})
	t.Setenv("STORAGE_EMULATOR_HOST", server.URL)
	client, err := storage.NewClient(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return &GCS{Client: client, Bucket: "passes-test"}
}

func verifiedAttrs(path string, gen, meta int, custom string) gcsExchange {
	body := fmt.Sprintf(`{"generation":"%d","metageneration":"%d","customTime":%q,"metadata":{"other":"preserve"}}`, gen, meta, custom)
	return gcsExchange{"GET " + path, 200, body, nil}
}

func renewRequest(t *testing.T, path string, gen, meta int, custom string, status int) gcsExchange {
	return gcsExchange{"PATCH " + path, status, verifiedAttrs(path, gen, meta+1, custom).body, func(r *http.Request) {
		q := r.URL.Query()
		if q.Get("ifGenerationMatch") != strconv.Itoa(gen) || q.Get("ifMetagenerationMatch") != strconv.Itoa(meta) || q.Has("generation") {
			t.Errorf("wrong live generation guards: %v", q)
		}
		var fields map[string]any
		if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
			t.Error(err)
		}
		delete(fields, "bucket") // The SDK includes the bucket name in PATCH.
		if len(fields) != 1 || fields["customTime"] != custom {
			t.Errorf("want only customTime=%s, got %v", custom, fields)
		}
	}}
}

func TestGCSVerifiedPromotion(t *testing.T) {
	const idle = 5 * 24 * time.Hour
	now := time.Date(2026, 3, 11, 18, 30, 0, 0, time.FixedZone("local", -4*3600))
	for _, tc := range []struct {
		name   string
		idle   time.Duration
		sealed bool
		at     time.Time
		custom string
		race   bool
	}{
		{"default", 0, false, now, "2026-03-11T22:30:00Z", false},
		{"cold sealed", idle, true, now, "2026-03-09T22:30:00Z", false},
		{"publication crosses midnight UTC", idle, false, now.Add(89 * time.Minute), "2026-03-10T00:00:00Z", false},
		{"sealed copy lost to an old shared file", idle, true, now, "2026-03-09T22:30:00Z", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := "stoopsealed\x01" + strings.Repeat("z", 40)
			digest := fmt.Sprintf("%x", blake3.Sum256([]byte(data)))
			prefix, hash := "", digest
			if tc.sealed {
				prefix, hash = "sealed/", strings.Repeat("a", 64)
			}
			stage := "staging/" + prefix + "42/" + hash + "/upload"
			final := "verified/" + prefix + "42/" + hash
			steps := []gcsExchange{{"GET " + testObjects + final, 404, "", nil}}
			copyStatus := 200
			if tc.race {
				copyStatus = 412
			}
			steps = append(steps,
				gcsExchange{"GET " + testObjects + stage, 200, fmt.Sprintf(`{"generation":"17","size":"%d"}`, len(data)), nil},
				gcsExchange{"GET /passes-test/" + stage, 200, data, func(r *http.Request) {
					if r.Header.Get("x-goog-if-generation-match") != "17" {
						t.Error("staged read was not pinned")
					}
				}},
				gcsExchange{"POST " + testObjects + stage + "/rewriteTo/b/passes-test/o/" + final, copyStatus, `{"done":true,"resource":{"generation":"18"}}`, func(r *http.Request) {
					q := r.URL.Query()
					if q.Get("ifSourceGenerationMatch") != "17" || q.Get("ifGenerationMatch") != "0" {
						t.Errorf("unsafe promotion: %v", q)
					}
					var fields map[string]any
					if err := json.NewDecoder(r.Body).Decode(&fields); err != nil || fields["customTime"] != tc.custom {
						t.Errorf("want promotion customTime=%s, got %v, %v", tc.custom, fields, err)
					}
				}},
			)
			if tc.race {
				steps = append(steps, verifiedAttrs(testObjects+final, 19, 3, "2026-03-04T01:00:00Z"), renewRequest(t, testObjects+final, 19, 3, "2026-03-05T22:30:00Z", 200))
			}
			g := lifecycleGCS(t, steps...)
			g.Idle, g.Sealed, g.Now = tc.idle, tc.sealed, func() time.Time { return tc.at }
			reservation := UploadReservation{Size: int64(len(data)), UploadID: "upload"}
			var err error
			if tc.sealed {
				err = g.FinalizeSealed(t.Context(), "42", hash, digest, reservation)
			} else {
				err = g.Finalize(t.Context(), "42", hash, reservation)
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A finalize repeated after promotion reads no bytes and copies nothing.
func TestGCSSealedFinalizeIsIdempotent(t *testing.T) {
	hash, final := strings.Repeat("a", 64), "verified/sealed/42/"+strings.Repeat("a", 64)
	g := lifecycleGCS(t, verifiedAttrs(testObjects+final, 19, 3, "2026-03-10T00:00:00Z"))
	g.Sealed, g.Now = true, func() time.Time { return time.Date(2026, 3, 11, 18, 30, 0, 0, time.UTC) }
	if err := g.FinalizeSealed(t.Context(), "42", hash, strings.Repeat("b", 64), UploadReservation{Size: 52, UploadID: "upload"}); err != nil {
		t.Fatal(err)
	}
}

func TestGCSRetain(t *testing.T) {
	path := testObjects + "verified/sealed/42/hash"
	until := time.Date(2026, 3, 16, 9, 12, 13, 123, time.UTC)
	const custom = "2026-03-09T09:12:13Z"
	const old = "2026-03-04T12:00:00Z"
	stale := verifiedAttrs(path, 7, 3, old)
	absent := gcsExchange{"GET " + path, 404, "", nil}
	conflict := renewRequest(t, path, 7, 3, custom, 412)
	for _, tc := range []struct {
		name    string
		steps   []gcsExchange
		found   bool
		wantErr bool
	}{
		{"missing", []gcsExchange{absent}, false, false},
		{"expired during update", []gcsExchange{stale, renewRequest(t, path, 7, 3, custom, 404)}, false, false},
		{"newer date stays", []gcsExchange{verifiedAttrs(path, 7, 3, "2026-03-12T18:00:00Z")}, true, false},
		{"same UTC date already covers expiry", []gcsExchange{verifiedAttrs(path, 7, 3, "2026-03-09T00:00:00Z")}, true, false},
		{"refresh", []gcsExchange{stale, renewRequest(t, path, 7, 3, custom, 200)}, true, false},
		{"concurrent later renewal", []gcsExchange{stale, conflict, verifiedAttrs(path, 7, 4, "2026-03-10T00:00:00Z")}, true, false},
		{"generation replaced", []gcsExchange{stale, conflict, verifiedAttrs(path, 8, 1, old), renewRequest(t, path, 8, 1, custom, 200)}, true, false},
		{"deleted after race", []gcsExchange{stale, conflict, absent}, false, false},
		{"missing metadata guard", []gcsExchange{verifiedAttrs(path, 7, 0, old)}, false, true},
		{"permission denied", []gcsExchange{stale, renewRequest(t, path, 7, 3, custom, 403)}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := lifecycleGCS(t, tc.steps...)
			g.Sealed = true
			found, err := g.Retain(t.Context(), "42", "hash", until)
			if found != tc.found || (err != nil) != tc.wantErr {
				t.Fatalf("Retain = %v, %v", found, err)
			}
		})
	}
}

func TestGCSReuseBeforePublication(t *testing.T) {
	path := testObjects + "verified/42/hash"
	now := time.Date(2026, 3, 11, 12, 30, 0, 0, time.UTC)
	g := lifecycleGCS(t,
		verifiedAttrs(path, 7, 3, "2026-03-04T12:00:00Z"),
		renewRequest(t, path, 7, 3, "2026-03-05T12:30:00Z", 200),
		verifiedAttrs(path, 7, 4, "2026-03-05T12:30:00Z"),
		verifiedAttrs(path, 7, 4, "2026-03-05T12:30:00Z"),
		renewRequest(t, path, 7, 4, "2026-03-06T12:30:00Z", 200),
	)
	g.Idle, g.Now = 5*24*time.Hour, func() time.Time { return now }
	for range 2 {
		result, err := g.Missing(t.Context(), "42", "hash", UploadReservation{})
		if err != nil || !result.Exists || result.URL != nil {
			t.Fatalf("Missing = %+v, %v", result, err)
		}
	}
	now = now.Add(24 * time.Hour)
	if err := g.Finalize(t.Context(), "42", "hash", UploadReservation{}); err != nil {
		t.Fatal(err)
	}
}

func TestGCSRollbackToSevenDays(t *testing.T) {
	path := testObjects + "verified/42/hash"
	now := time.Date(2026, 3, 11, 12, 30, 0, 0, time.UTC)
	// A five-day copy still covers the upload bridge. Only the actual
	// seven-day publication needs to advance its lifecycle date.
	g := lifecycleGCS(t,
		verifiedAttrs(path, 7, 1, "2026-03-09T12:30:00Z"),
		verifiedAttrs(path, 7, 1, "2026-03-09T12:30:00Z"),
		renewRequest(t, path, 7, 1, "2026-03-11T12:30:00Z", 200),
		verifiedAttrs(path, 7, 2, "2026-03-11T12:30:00Z"),
	)
	g.Now = func() time.Time { return now }
	if err := g.Finalize(t.Context(), "42", "hash", UploadReservation{}); err != nil {
		t.Fatal(err)
	}
	if found, err := g.Retain(t.Context(), "42", "hash", now.Add(7*24*time.Hour)); err != nil || !found {
		t.Fatalf("Retain = %v, %v", found, err)
	}
	if result, err := g.Missing(t.Context(), "42", "hash", UploadReservation{}); err != nil || !result.Exists {
		t.Fatalf("Missing = %+v, %v", result, err)
	}
}
