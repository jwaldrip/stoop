package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
)

var ErrInvalid = errors.New("invalid project identity")

func PKey(key []byte, project string) (string, error) {
	if len(key) != 32 || len(project) != 64 || strings.ToLower(project) != project {
		return "", ErrInvalid
	}
	decoded, err := hex.DecodeString(project)
	if err != nil {
		return "", ErrInvalid
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("stoop project key v1\n"))
	_, _ = mac.Write(decoded)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(mac.Sum(nil))[:26]), nil
}
