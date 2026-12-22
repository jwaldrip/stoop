package duration

import (
	"math"
	"reflect"
	"testing"
)

func TestParts(t *testing.T) {
	for _, tc := range []struct {
		minutes int64
		want    []Part
	}{
		{0, []Part{{0, "m", "minute"}}},
		{1, []Part{{1, "m", "minute"}}},
		{934*60 + 40, []Part{{5, "w", "week"}, {3, "d", "day"}, {22, "h", "hour"}, {40, "m", "minute"}}},
		{365*24*60 - 1, []Part{{52, "w", "week"}, {23, "h", "hour"}, {59, "m", "minute"}}},
		{365 * 24 * 60, []Part{{1, "y", "year"}}},
		{math.MaxInt64, []Part{{17548272520652, "y", "year"}, {8, "w", "week"}, {2, "d", "day"}, {18, "h", "hour"}, {7, "m", "minute"}}},
	} {
		if got := Parts(tc.minutes); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parts(%d) = %#v, want %#v", tc.minutes, got, tc.want)
		}
	}
}
