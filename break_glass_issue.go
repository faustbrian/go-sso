package sso

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// MaxBreakGlassReasonBytes bounds the protected issuance reason before any
// commitment, storage or audit work.
const MaxBreakGlassReasonBytes = 1024

// ValidateBreakGlassReason accepts a nonblank valid UTF-8 reason of at most
// MaxBreakGlassReasonBytes with no control (Cc), format (Cf), line separator
// (Zl) or paragraph separator (Zp) characters, so a reason cannot forge or hide
// audit lines or reorder displayed text. It neither trims nor
// normalizes. Failure returns ErrInvalidInput without echoing the reason.
func ValidateBreakGlassReason(reason string) error {
	if len(reason) > MaxBreakGlassReasonBytes || strings.TrimSpace(reason) == "" || !utf8.ValidString(reason) ||
		strings.IndexFunc(reason, unsafeBreakGlassReasonRune) >= 0 {
		return ErrInvalidInput
	}
	return nil
}

func unsafeBreakGlassReasonRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// MaxBreakGlassLifetime bounds every break-glass grant. A request may only
// shorten it.
const MaxBreakGlassLifetime = 15 * time.Minute

// BreakGlassIssueRequest is the storage-neutral identity.sso.break-glass.issue
// request: one organization, its expected enforcement revision, one named
// recipient, a protected reason and an optional expiry. Preserve every field
// and the key across retries; there is no caller-selected command ID.
// Validation performs no I/O, authorization, recipient lookup or policy read.
//
// ExpiresAt satisfies the v1 "bounded expiry": zero selects the full
// MaxBreakGlassLifetime, and a whole-second UTC instant shortens the grant.
// Issuance happens at server time, so the adapter refuses with ErrInvalidInput
// an ExpiresAt that is not after its issuance instant or is more than
// MaxBreakGlassLifetime after it; it is never silently clamped.
//
// Recipient follows the identity directory ID profile: 1..128 bytes of valid
// UTF-8 with no space, C0 control or DEL character. The v1 contract allows up to 256 bytes, but no
// identity user can have such an ID, so a longer recipient is refused.
type BreakGlassIssueRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	PolicyVersion  uint64
	Recipient      identity.UserID
	Reason         string
	ExpiresAt      time.Time
	IdempotencyKey identity.IdempotencyKey
}

// Validate checks the closed request shape. Scope IDs use the 1–128 printable
// ASCII profile and the recipient the identity user ID profile; the revision
// is positive and leaves room for a successor; a set expiry is a whole-second
// UTC instant. Every failure returns ErrInvalidInput without echoing input.
func (r BreakGlassIssueRequest) Validate() error {
	if !providerClaimName(string(r.TenantID)) || !providerClaimName(string(r.OrganizationID)) ||
		!ValidBreakGlassRecipient(r.Recipient) || r.PolicyVersion == 0 || r.PolicyVersion == math.MaxUint64 ||
		r.IdempotencyKey == (identity.IdempotencyKey{}) || !r.ExpiresAt.IsZero() && !breakGlassInstant(r.ExpiresAt) {
		return ErrInvalidInput
	}
	return ValidateBreakGlassReason(r.Reason)
}

// ValidBreakGlassRecipient reports whether a recipient fits the identity
// directory ID profile the signed grant carries: 1..128 bytes of valid UTF-8
// with no rune at or below U+0020 and no DEL. It matches the profile exactly,
// so other Unicode, including C1 controls, is accepted as identity accepts it.
func ValidBreakGlassRecipient(id identity.UserID) bool {
	if len(id) == 0 || len(id) > 128 || !utf8.ValidString(string(id)) {
		return false
	}
	for _, r := range string(id) {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

func breakGlassInstant(t time.Time) bool {
	return t.Location() == time.UTC && t.Nanosecond() == 0 && t.Unix() > 0 && t.Year() <= 9999
}

// BreakGlassExpiry returns the grant's exact expiry for an issuance instant:
// the full MaxBreakGlassLifetime for a zero request expiry, otherwise the
// request's expiry when it is after issuedAt and within the bound. Anything
// else returns ErrInvalidInput; the lifetime is never clamped or extended.
func (r BreakGlassIssueRequest) BreakGlassExpiry(issuedAt time.Time) (time.Time, error) {
	limit := issuedAt.Add(MaxBreakGlassLifetime)
	if r.ExpiresAt.IsZero() {
		return limit, nil
	}
	if !breakGlassInstant(r.ExpiresAt) || !r.ExpiresAt.After(issuedAt) || r.ExpiresAt.After(limit) {
		return time.Time{}, ErrInvalidInput
	}
	return r.ExpiresAt, nil
}

func (BreakGlassIssueRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.BreakGlassIssueRequest(redacted)"))
}
func (BreakGlassIssueRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (BreakGlassIssueRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (BreakGlassIssueRequest) LogValue() slog.Value {
	return slog.StringValue("sso.BreakGlassIssueRequest(redacted)")
}

// BreakGlassCredential is reveal-once custody of an issued break-glass
// capability. Reveal lends the exact credential to one synchronous callback;
// every later call fails with ErrConflict. Revealing neither authenticates the
// recipient nor consumes the grant; identity.sso.break-glass.consume does.
// Implementations must redact fmt and slog output and refuse JSON and text
// marshalling, so the custody never reaches logs or wire encodings.
type BreakGlassCredential interface {
	Reveal(context.Context, func(context.Context, []byte) error) error
}

// BreakGlassIssueResult carries the operation receipt and safe commit metadata.
// Credential is non-nil only for the fresh acknowledged original commit;
// retries, conflicts, unknown outcomes and recovery never carry one.
type BreakGlassIssueResult struct {
	Receipt    identity.CommandResult
	AuditID    string
	ExpiresAt  time.Time
	Credential BreakGlassCredential
}

func (BreakGlassIssueResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.BreakGlassIssueResult(redacted)"))
}
func (BreakGlassIssueResult) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (BreakGlassIssueResult) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (BreakGlassIssueResult) LogValue() slog.Value {
	return slog.StringValue("sso.BreakGlassIssueResult(redacted)")
}
