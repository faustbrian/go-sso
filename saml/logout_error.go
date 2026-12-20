package saml

import (
	"fmt"
	"log/slog"

	"github.com/faustbrian/go-sso"
)

// LogoutError retains the authoritative local session outcome when a selected
// SP logout start or response settlement fails. The owner must populate
// LocalRevocation from its local session operation, never from SAML wire data.
// Like LocalRevocation, this projection does not itself establish authority.
//
// Cause preserves errors.Is/errors.As classification, including cancellation
// and unknown-commit reconciliation. Error, formatting and implicit encoding
// never disclose the selected session or the potentially sensitive cause.
// A zero value has no valid selected-session projection.
type LogoutError struct {
	LocalRevocation LocalRevocation
	Cause           error
}

func (LogoutError) Error() string { return "saml: selected logout failed" }

// Unwrap preserves the original operation error without changing its outcome.
func (e LogoutError) Unwrap() error { return e.Cause }

func (LogoutError) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("saml.LogoutError(redacted)"))
}

func (LogoutError) LogValue() slog.Value         { return slog.StringValue("saml.LogoutError(redacted)") }
func (LogoutError) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (LogoutError) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// InvalidLogoutRequestError identifies malformed or unsupported SP logout input
// rejected before authoritative local-session selection. It has no session or
// revocation field and must not be used for a post-selection failure.
type InvalidLogoutRequestError struct{}

func (InvalidLogoutRequestError) Error() string { return "saml: invalid logout request" }

// Unwrap preserves both protocol-leaf and native SSO invalid-input identities.
func (InvalidLogoutRequestError) Unwrap() []error {
	return []error{ErrInvalidInput, sso.ErrInvalidInput}
}
