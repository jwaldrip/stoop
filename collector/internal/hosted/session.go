package hosted

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// sessionData is a login state or a session. An empty Provider means GitHub,
// which keeps sessions sealed before other providers existed. A token is only
// ever sent to the provider and host it names.
type sessionData struct {
	Kind     string `json:"kind"`
	Provider string `json:"provider,omitempty"`
	Host     string `json:"host,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
	Verifier string `json:"verifier,omitempty"`
	Return   string `json:"return,omitempty"`
	UserID   int64  `json:"user_id,omitempty"`
	Token    string `json:"token,omitempty"`
	// Device is the user code of a `stoop login` request being signed in.
	Device string `json:"device,omitempty"`
	// Account names who signed in for it, shown before consent. Only the
	// browser holds it, so it is gone when the request expires.
	Account string `json:"account,omitempty"`
	Expiry  int64  `json:"expiry"`
}
type sessions struct {
	aead cipher.AEAD
}

func newSessions(key []byte) (*sessions, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid session key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sessions{aead: aead}, nil
}

func randomValue(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *sessions) seal(v sessionData) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, b, nil)), nil
}

func (s *sessions) read(r *http.Request, kind string) (sessionData, error) {
	var v sessionData
	c, err := r.Cookie("__session")
	if err != nil || len(c.Value) > 8192 {
		return v, errDenied
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
	if err != nil || len(b) < s.aead.NonceSize() {
		return v, errDenied
	}
	b, err = s.aead.Open(nil, b[:s.aead.NonceSize()], b[s.aead.NonceSize():], nil)
	if err != nil || json.Unmarshal(b, &v) != nil || v.Kind != kind || v.Expiry <= time.Now().Unix() {
		return sessionData{}, errDenied
	}
	return v, nil
}

func (s *sessions) set(w http.ResponseWriter, v sessionData) error {
	value, err := s.seal(v)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: "__session", Value: value, Path: "/", Expires: time.Unix(v.Expiry, 0), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return nil
}

// github reads a GitHub session. Another provider's session is not one.
func (s *sessions) github(r *http.Request) (sessionData, error) {
	v, err := s.read(r, "session")
	if err == nil && v.Provider != "" {
		return sessionData{}, errDenied
	}
	return v, err
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "__session", Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
