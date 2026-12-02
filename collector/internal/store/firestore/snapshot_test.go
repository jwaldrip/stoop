package firestorestore

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

func TestEmulatorSupportsReadOnlyAggregation(t *testing.T) {
	host := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if host == "" {
		if os.Getenv("STORE_REQUIRE_EMULATOR") == "1" {
			t.Fatal("emulator required")
		}
		t.Skip("emulator not configured")
	}
	address, _, err := net.SplitHostPort(host)
	if err != nil || net.ParseIP(address) == nil || !net.ParseIP(address).IsLoopback() {
		t.Fatal("emulator must be loopback")
	}
	ctx := context.Background()
	client, err := firestore.NewClient(ctx, fmt.Sprintf("stoop-snap-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	err = client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		q := client.Collection("jobs").Where("source", "==", "github-actions")
		_, err := q.NewAggregationQuery().WithCount("jobs").Transaction(tx).Get(ctx)
		return err
	}, firestore.ReadOnly)
	if err != nil {
		t.Fatalf("read-only aggregation: %v", err)
	}
}
