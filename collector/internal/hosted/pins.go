package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// RemotePin asks the pass service at address to pin a Buildkite pipeline to
// source. client signs each call as this service.
func RemotePin(client *http.Client, address string) func(context.Context, string, string) (bool, error) {
	return func(ctx context.Context, tenant, source string) (bool, error) {
		body, err := json.Marshal(map[string]string{"tenant": tenant, "source": source})
		if err != nil {
			return false, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
		if err != nil {
			return false, err
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return false, errors.New("pass service unavailable")
		}
		defer res.Body.Close()
		var answer struct {
			Pinned *bool `json:"pinned"`
		}
		if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<10)).Decode(&answer) != nil || answer.Pinned == nil {
			return false, errors.New("pass service unavailable")
		}
		return *answer.Pinned, nil
	}
}
