package sso

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// MaxRetryAfter bounds UnavailableError.RetryAfter guidance.
const MaxRetryAfter = time.Hour

// ConflictError is the v1 typed expected-version, idempotency fingerprint,
// uniqueness, replay or state conflict. It is stable and redacted.
// errors.Is matches it against ErrConflict in both directions.
type ConflictError struct{}

func (ConflictError) Error() string { return string(ErrConflict) }

// Is reports class equality with ErrConflict.
func (ConflictError) Is(target error) bool { return target == ErrConflict }

// InvalidArgumentError is the v1 typed malformed, duplicate, stale,
// unsupported, oversized or out-of-policy input denial. It is stable and
// redacted. errors.Is matches it against ErrInvalidInput in both directions.
type InvalidArgumentError struct{}

func (InvalidArgumentError) Error() string { return string(ErrInvalidInput) }

// Is reports class equality with ErrInvalidInput.
func (InvalidArgumentError) Is(target error) bool { return target == ErrInvalidInput }

// UnauthorizedError is the v1 typed authorization or actor, owner, tenant,
// organization, subject, audience or purpose binding denial. It never
// enumerates which binding failed. HTTP adapters map it to 403 Forbidden; it
// is not an authentication challenge and never selects 401. errors.Is matches
// it against ErrForbidden in both directions.
type UnauthorizedError struct{}

func (UnauthorizedError) Error() string { return string(ErrForbidden) }

// Is reports class equality with ErrForbidden.
func (UnauthorizedError) Is(target error) bool { return target == ErrForbidden }

// UnavailableError is the v1 typed provider, cryptographic, persistence,
// reconciliation or retryable throttling unavailability. It is never converted
// to success. RetryAfter is optional guidance bounded to 0..MaxRetryAfter;
// callers read RetryDelay(), never the raw field, which ignores zero and
// out-of-bounds values. The message never includes it. Use values, not
// pointers: errors.As targets *UnavailableError and Is matches values.
// errors.Is matches any UnavailableError, whatever its RetryAfter, and
// ErrUnavailable in both directions; ErrThrottled also matches it.
type UnavailableError struct {
	RetryAfter time.Duration
}

func (UnavailableError) Error() string { return string(ErrUnavailable) }

// Is reports class equality with ErrUnavailable and every UnavailableError.
func (UnavailableError) Is(target error) bool {
	if target == ErrUnavailable {
		return true
	}
	_, ok := target.(UnavailableError)
	return ok
}

// RetryDelay returns RetryAfter only when it lies in (0, MaxRetryAfter];
// otherwise it returns zero, which supplies no guidance.
func (e UnavailableError) RetryDelay() time.Duration {
	if e.RetryAfter <= 0 || e.RetryAfter > MaxRetryAfter {
		return 0
	}
	return e.RetryAfter
}

// errUnknownCompletion is the internal class of the v1 unknown_completion
// variants. It is never returned; those variants also match any
// identity.UnknownCommitError.
const errUnknownCompletion Error = "sso: unknown completion"

// errorClass is implemented by the class errors and every v1 variant.
type errorClass interface{ ssoErrorClass() Error }

// classRoot marks the four class-level errors, which match every variant of
// their class; variants never match a sibling operation's variant.
type classRoot interface {
	errorClass
	ssoClassRoot()
}

func (ConflictError) ssoErrorClass() Error        { return ErrConflict }
func (InvalidArgumentError) ssoErrorClass() Error { return ErrInvalidInput }
func (UnauthorizedError) ssoErrorClass() Error    { return ErrForbidden }
func (UnavailableError) ssoErrorClass() Error     { return ErrUnavailable }
func (ConflictError) ssoClassRoot()               {}
func (InvalidArgumentError) ssoClassRoot()        {}
func (UnauthorizedError) ssoClassRoot()           {}
func (UnavailableError) ssoClassRoot()            {}

func matchesErrorClass(class Error, target error) bool {
	// target is the errors.Is comparison value, never a wrapped chain:
	// errors.Is unwraps the error side before calling Is.
	switch t := target.(type) {
	//glippy:ignore error-type-assertion -- Is receives the errors.Is target, which is never unwrapped
	case Error:
		return t == class
	case classRoot:
		return t.ssoErrorClass() == class
	//glippy:ignore error-type-assertion -- Is receives the errors.Is target, which is never unwrapped
	case identity.UnknownCommitError:
		return class == errUnknownCompletion
	}
	return false
}

// Is lets errors.Is match a legacy Error against its v1 class error and every
// v1 operation variant of that class, so callers can migrate to the typed
// errors without missing existing returns. ErrThrottled belongs to the
// UnavailableError class, v1's home for retryable throttling; an
// UnavailableError is not necessarily throttling, so the reverse match does
// not hold. The match is through errors.Is only: a legacy sentinel is not a
// typed value, so errors.As(ErrUnavailable, &UnavailableError{}) is false.
// While producers still return sentinels, a sentinel matches every
// operation's variant of its class, so variant checks cannot yet tell
// operations apart; that holds once the typed returns land.
func (e Error) Is(target error) bool {
	c, ok := target.(errorClass)
	return ok && c.ssoErrorClass() == e.class()
}

// class maps a legacy sentinel onto its v1 class sentinel.
func (e Error) class() Error {
	if e == ErrThrottled {
		return ErrUnavailable
	}
	return e
}
