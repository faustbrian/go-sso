package saml

import (
	"fmt"
	"log/slog"
)

// IDPLogoutError retains the complete ordered local outcome snapshot selected
// by an authenticated inbound IdP LogoutRequest. Each entry describes only its
// original local session; remote messages cannot supply this projection or
// change an unknown local revocation into a committed one. The native owner
// returns a snapshot separate from the result's slice. Callers must not mutate
// a shared error while another goroutine reads it.
//
// Cause preserves errors.Is/errors.As classification, including cancellation
// and unknown-commit recovery. Implicit diagnostics and encoding redact every
// session and the cause. The zero value contains no selected-session evidence;
// this value is a projection, never authorization or persistence proof.
type IDPLogoutError struct {
	LocalRevocations []LocalRevocation
	Cause            error
}

func (IDPLogoutError) Error() string { return "saml: selected IdP logout failed" }

// Unwrap preserves the existing owner error without changing any local outcome.
func (e IDPLogoutError) Unwrap() error { return e.Cause }

func (IDPLogoutError) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("saml.IDPLogoutError(redacted)"))
}
func (IDPLogoutError) LogValue() slog.Value         { return slog.StringValue("saml.IDPLogoutError(redacted)") }
func (IDPLogoutError) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (IDPLogoutError) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
