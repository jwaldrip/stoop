package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/identity"
)

const (
	issuer   = "https://token.actions.githubusercontent.com"
	jwksURL  = issuer + "/.well-known/jwks"
	maxToken = 8192
	maxKeys  = 65536
)

var (
	ErrInvalid     = errors.New("invalid token")
	ErrUnavailable = errors.New("identity keys unavailable")
)

type Verifier struct {
	audiences            []string
	url                  string
	client               *http.Client
	now                  func() time.Time
	mu                   sync.Mutex
	keys                 map[string]*rsa.PublicKey
	expires, nextAttempt time.Time
	lastFailed           bool
	fetching             chan struct{}
}

// New accepts tokens for audience and for any further non-empty one.
func New(audience string, more ...string) *Verifier {
	v := newVerifier(audience, jwksURL, &http.Client{}, time.Now)
	for _, extra := range more {
		if extra != "" {
			v.audiences = append(v.audiences, extra)
		}
	}
	return v
}

func newVerifier(audience, url string, client *http.Client, now func() time.Time) *Verifier {
	copy := *client
	copy.Timeout = 1500 * time.Millisecond
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Verifier{audiences: []string{audience}, url: url, client: &copy, now: now}
}

func object(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrInvalid
	}
	result := map[string]json.RawMessage{}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		name, ok := token.(string)
		if !ok {
			return nil, ErrInvalid
		}
		if _, exists := result[name]; exists {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, ErrInvalid
		}
		result[name] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrInvalid
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	return result, nil
}

func stringClaim(fields map[string]json.RawMessage, name string) (string, error) {
	var value string
	raw := fields[name]
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil || value == "" {
		return "", ErrInvalid
	}
	return value, nil
}

func integerClaim(fields map[string]json.RawMessage, name string) (int64, error) {
	var value int64
	raw := fields[name]
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &value) != nil {
		return 0, ErrInvalid
	}
	return value, nil
}

type Identity struct {
	Repository, RepositoryID, OwnerID, CheckRunID string
	Visibility                                    string
	WorkflowRef, JobWorkflowRef, Ref, EventName   string
	RunID, RunAttempt, WorkflowSHA, SHA, Actor    string
	ExpiresAt                                     int64
}

func (v *Verifier) Verify(ctx context.Context, token string) (Identity, error) {
	var zero Identity
	if len(token) == 0 || len(token) > maxToken {
		return zero, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return zero, ErrInvalid
	}
	enc := base64.RawURLEncoding.Strict()
	header, err := enc.DecodeString(parts[0])
	if err != nil {
		return zero, ErrInvalid
	}
	claims, err := enc.DecodeString(parts[1])
	if err != nil {
		return zero, ErrInvalid
	}
	signature, err := enc.DecodeString(parts[2])
	if err != nil || len(signature) == 0 {
		return zero, ErrInvalid
	}
	head, err := object(header)
	if err != nil {
		return zero, ErrInvalid
	}
	algorithm, err := stringClaim(head, "alg")
	if err != nil || algorithm != "RS256" {
		return zero, ErrInvalid
	}
	kid, err := stringClaim(head, "kid")
	if err != nil || len(kid) > 128 {
		return zero, ErrInvalid
	}
	fields, err := object(claims)
	if err != nil {
		return zero, ErrInvalid
	}
	iss, err := stringClaim(fields, "iss")
	if err != nil || iss != issuer {
		return zero, ErrInvalid
	}
	aud, err := stringClaim(fields, "aud")
	if err != nil || !slices.Contains(v.audiences, aud) {
		return zero, ErrInvalid
	}
	repo, err := stringClaim(fields, "repository")
	if err != nil {
		return zero, ErrInvalid
	}
	if _, err = identity.RepositoryProject(repo); err != nil {
		return zero, ErrInvalid
	}
	repoID, err := stringClaim(fields, "repository_id")
	if err != nil {
		return zero, ErrInvalid
	}
	if _, err = identity.RepositoryIDProject(repoID); err != nil {
		return zero, ErrInvalid
	}
	ownerID, err := stringClaim(fields, "repository_owner_id")
	if err != nil {
		return zero, ErrInvalid
	}
	if _, err = identity.RepositoryIDProject(ownerID); err != nil {
		return zero, ErrInvalid
	}
	checkRunID := ""
	if _, exists := fields["check_run_id"]; exists {
		checkRunID, err = stringClaim(fields, "check_run_id")
		if err != nil {
			return zero, ErrInvalid
		}
		if _, err = identity.RepositoryIDProject(checkRunID); err != nil {
			return zero, ErrInvalid
		}
	}
	exp, err := integerClaim(fields, "exp")
	if err != nil {
		return zero, ErrInvalid
	}
	nbf, err := integerClaim(fields, "nbf")
	if err != nil {
		return zero, ErrInvalid
	}
	iat, err := integerClaim(fields, "iat")
	if err != nil {
		return zero, ErrInvalid
	}
	now := v.now().UTC().Unix()
	if exp <= now-60 || nbf > now+60 || iat > now+60 {
		return zero, ErrInvalid
	}
	key, err := v.key(ctx, kid)
	if err != nil {
		return zero, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return zero, ErrInvalid
	}
	var workflowRef, jobWorkflowRef, ref, eventName, runID, runAttempt, workflowSHA, sha, actor, visibility string
	for name, value := range map[string]*string{
		"workflow_ref": &workflowRef, "job_workflow_ref": &jobWorkflowRef,
		"ref": &ref, "event_name": &eventName, "run_id": &runID,
		"run_attempt": &runAttempt, "workflow_sha": &workflowSHA, "sha": &sha, "actor": &actor,
		"repository_visibility": &visibility,
	} {
		if _, exists := fields[name]; exists {
			*value, err = stringClaim(fields, name)
			if err != nil {
				return zero, ErrInvalid
			}
		}
	}
	return Identity{
		Repository: repo, RepositoryID: repoID, OwnerID: ownerID, CheckRunID: checkRunID, Visibility: visibility,
		WorkflowRef: workflowRef, JobWorkflowRef: jobWorkflowRef, Ref: ref, EventName: eventName,
		RunID: runID, RunAttempt: runAttempt, WorkflowSHA: workflowSHA, SHA: sha, Actor: actor, ExpiresAt: exp,
	}, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	for {
		v.mu.Lock()
		now := v.now()
		if now.Before(v.expires) {
			if key := v.keys[kid]; key != nil {
				v.mu.Unlock()
				return key, nil
			}
		}
		if pending := v.fetching; pending != nil {
			v.mu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return nil, ErrUnavailable
			}
		}
		if now.Before(v.nextAttempt) {
			unavailable := v.lastFailed || !now.Before(v.expires)
			v.mu.Unlock()
			if unavailable {
				return nil, ErrUnavailable
			}
			return nil, ErrInvalid
		}
		pending := make(chan struct{})
		v.fetching, v.nextAttempt = pending, now.Add(time.Minute)
		v.mu.Unlock()
		go v.refresh(pending)
		select {
		case <-pending:
		case <-ctx.Done():
			return nil, ErrUnavailable
		}
	}
}

func (v *Verifier) refresh(pending chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	keys, err := v.fetch(ctx)
	v.mu.Lock()
	v.lastFailed = err != nil
	if err == nil {
		v.keys, v.expires = keys, v.now().Add(time.Hour)
	}
	v.fetching = nil
	close(pending)
	v.mu.Unlock()
}

func (v *Verifier) fetch(ctx context.Context) (keys map[string]*rsa.PublicKey, err error) {
	defer func() {
		if recover() != nil {
			keys, err = nil, ErrUnavailable
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	res, err := v.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxKeys+1))
	if err != nil || len(body) > maxKeys {
		return nil, ErrUnavailable
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil, ErrUnavailable
	}
	keys = map[string]*rsa.PublicKey{}
	decoder := base64.RawURLEncoding.Strict()
	for _, entry := range doc.Keys {
		if entry.Kty != "RSA" || entry.Kid == "" || len(entry.Kid) > 128 || (entry.Alg != "" && entry.Alg != "RS256") || (entry.Use != "" && entry.Use != "sig") {
			continue
		}
		n, err := decoder.DecodeString(entry.N)
		if err != nil || len(n) > maxToken*3/4 {
			continue
		}
		e, err := decoder.DecodeString(entry.E)
		if err != nil || !bytes.Equal(e, []byte{1, 0, 1}) {
			continue
		}
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 {
			continue
		}
		if _, exists := keys[entry.Kid]; exists {
			return nil, ErrUnavailable
		}
		keys[entry.Kid] = &rsa.PublicKey{N: modulus, E: 65537}
	}
	if len(keys) == 0 {
		return nil, ErrUnavailable
	}
	return keys, nil
}
