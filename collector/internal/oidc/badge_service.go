package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"google.golang.org/api/idtoken"
)

const badgeServiceAudience = "https://metrics.stoop.build/v1/repository-badge"

// BadgeServiceVerifier accepts only the Reports service account's Google ID tokens.
type BadgeServiceVerifier struct {
	email    string
	now      func() time.Time
	validate func(context.Context, string, string) (*idtoken.Payload, error)
}

func NewBadgeServiceVerifier(project string) *BadgeServiceVerifier {
	return &BadgeServiceVerifier{
		email:    "stoop-metrics-reports-run@" + project + ".iam.gserviceaccount.com",
		now:      time.Now,
		validate: idtoken.Validate,
	}
}

func (v *BadgeServiceVerifier) Verify(ctx context.Context, token string) error {
	if len(token) == 0 || len(token) > maxToken {
		return ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ErrInvalid
	}
	decoder := base64.RawURLEncoding.Strict()
	header, err := decoder.DecodeString(parts[0])
	if err != nil {
		return ErrInvalid
	}
	head, err := object(header)
	if err != nil {
		return ErrInvalid
	}
	alg, err := stringClaim(head, "alg")
	if err != nil || alg != "RS256" {
		return ErrInvalid
	}
	kid, err := stringClaim(head, "kid")
	if err != nil || len(kid) > 128 {
		return ErrInvalid
	}
	claims, err := decoder.DecodeString(parts[1])
	if err != nil {
		return ErrInvalid
	}
	fields, err := object(claims)
	if err != nil {
		return ErrInvalid
	}
	iss, err := stringClaim(fields, "iss")
	if err != nil || iss != "https://accounts.google.com" {
		return ErrInvalid
	}
	aud, err := stringClaim(fields, "aud")
	if err != nil || aud != badgeServiceAudience {
		return ErrInvalid
	}
	email, err := stringClaim(fields, "email")
	if err != nil || email != v.email {
		return ErrInvalid
	}
	var verified bool
	if json.Unmarshal(fields["email_verified"], &verified) != nil || !verified {
		return ErrInvalid
	}
	exp, err := integerClaim(fields, "exp")
	if err != nil {
		return ErrInvalid
	}
	iat, err := integerClaim(fields, "iat")
	if err != nil || iat <= 0 || exp <= iat {
		return ErrInvalid
	}
	now := v.now().UTC().Unix()
	if exp <= now || iat > now {
		return ErrInvalid
	}
	if _, present := fields["nbf"]; present {
		nbf, err := integerClaim(fields, "nbf")
		if err != nil || nbf > now {
			return ErrInvalid
		}
	}
	if _, err := v.validate(ctx, token, badgeServiceAudience); err != nil {
		return ErrInvalid
	}
	return nil
}
