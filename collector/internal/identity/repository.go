package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// RepositoryProject uses the same canonical identity as an actions report.
func RepositoryProject(repository string) (string, error) {
	owner, name, ok := strings.Cut(repository, "/")
	if !ok || strings.Contains(name, "/") {
		return "", ErrInvalid
	}
	for _, part := range [2]string{owner, name} {
		if part == "" || part == "." || part == ".." {
			return "", ErrInvalid
		}
		for _, c := range []byte(part) {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
				return "", ErrInvalid
			}
		}
	}
	canonical := "github.com/" + strings.ToLower(repository)
	h := sha256.New()
	_, _ = h.Write([]byte("stoop metrics project v1\n"))
	_, _ = h.Write([]byte(canonical))
	return hex.EncodeToString(h.Sum(nil)), nil
}
