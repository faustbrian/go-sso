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

// BreakGlassIssueRequest is the storage-neutral identity.sso.break-glass.issue
// request: one organization, its expected enforcement revision, one named
// recipient and a protected reason. The grant lifetime is adapter-owned and
// cannot be chosen by the caller. Preserve every field and the key across
// retries; there is no caller-selected command ID. Validation performs no I/O,
// authorization, recipient lookup or policy read.
type BreakGlassIssueRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	PolicyVersion  uint64
	Recipient      identity.UserID
	Reason         string
	IdempotencyKey identity.IdempotencyKey
}

// Validate checks the closed request shape. Scope and recipient IDs use the
// 1–128 printable ASCII profile; the revision is positive and leaves room for a
// successor. Every failure returns ErrInvalidInput without echoing input.
func (r BreakGlassIssueRequest) Validate() error {
	if !providerClaimName(string(r.TenantID)) || !providerClaimName(string(r.OrganizationID)) ||
		!providerClaimName(string(r.Recipient)) || r.PolicyVersion == 0 || r.PolicyVersion == math.MaxUint64 ||
		r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return ErrInvalidInput
	}
	return ValidateBreakGlassReason(r.Reason)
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
