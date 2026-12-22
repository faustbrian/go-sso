package sso

import "time"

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
// enumerates which binding failed. errors.Is matches it against ErrForbidden
// in both directions.
type UnauthorizedError struct{}

func (UnauthorizedError) Error() string { return string(ErrForbidden) }

// Is reports class equality with ErrForbidden.
func (UnauthorizedError) Is(target error) bool { return target == ErrForbidden }

// UnavailableError is the v1 typed provider, cryptographic, persistence or
// reconciliation unavailability. It is never converted to success. RetryAfter
// is optional guidance bounded to 0..MaxRetryAfter; zero supplies none and an
// out-of-bounds value is ignored by RetryDelay. The message never includes it.
// errors.Is matches any UnavailableError, whatever its RetryAfter, and
// ErrUnavailable in both directions.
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

// Is lets errors.Is match a legacy Error against its v1 typed class, so
// callers can migrate to the typed errors without missing existing returns.
func (e Error) Is(target error) bool {
	switch target.(type) {
	case ConflictError:
		return e == ErrConflict
	case InvalidArgumentError:
		return e == ErrInvalidInput
	case UnauthorizedError:
		return e == ErrForbidden
	case UnavailableError:
		return e == ErrUnavailable
	}
	return false
}
