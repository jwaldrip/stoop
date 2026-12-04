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

// RepositoryIDProject binds a project to GitHub's immutable repository ID.
func RepositoryIDProject(id string) (string, error) {
	if len(id) == 0 || len(id) > 20 || id[0] < '1' || id[0] > '9' {
		return "", ErrInvalid
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return "", ErrInvalid
		}
	}
	sum := sha256.Sum256([]byte("stoop metrics repository v1\ngithub.com/" + id))
	return hex.EncodeToString(sum[:]), nil
}
