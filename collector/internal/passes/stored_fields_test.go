package passes

import (
	"errors"
	"testing"
	"time"
)

func TestStoredPassRowsMustCarryExpiryAndContestFields(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		data map[string]interface{}
		ok   bool
	}{
		{"uncontested", map[string]interface{}{"expire_at": now, "pass": map[string]interface{}{"contested_by": nil}}, true},
		{"contested", map[string]interface{}{"expire_at": now, "pass": map[string]interface{}{"contested_by": map[string]interface{}{"run_id": "1"}}}, true},
		{"missing expiry", map[string]interface{}{"pass": map[string]interface{}{"contested_by": nil}}, false},
		{"zero expiry", map[string]interface{}{"expire_at": time.Time{}, "pass": map[string]interface{}{"contested_by": nil}}, false},
		{"wrong expiry type", map[string]interface{}{"expire_at": "soon", "pass": map[string]interface{}{"contested_by": nil}}, false},
		{"missing contest field", map[string]interface{}{"expire_at": now, "pass": map[string]interface{}{}}, false},
		{"missing pass map", map[string]interface{}{"expire_at": now}, false},
		{"empty row", map[string]interface{}{}, false},
	} {
		err := requireStoredFields(tc.data)
		if tc.ok && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", tc.name, err)
		}
	}
}
