package sso_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestTypedErrorsMatchLegacyClassesBothWays(t *testing.T) {
	classes := []struct {
		legacy sso.Error
		typed  error
	}{
		{sso.ErrConflict, sso.ConflictError{}},
		{sso.ErrInvalidInput, sso.InvalidArgumentError{}},
		{sso.ErrForbidden, sso.UnauthorizedError{}},
		{sso.ErrUnavailable, sso.UnavailableError{}},
	}
	for _, c := range classes {
		wrappedLegacy := fmt.Errorf("context: %w", c.legacy)
		wrappedTyped := fmt.Errorf("context: %w", c.typed)
		if !errors.Is(c.legacy, c.typed) || !errors.Is(wrappedLegacy, c.typed) {
			t.Fatalf("legacy %q does not match typed %T", c.legacy, c.typed)
		}
		if !errors.Is(c.typed, c.legacy) || !errors.Is(wrappedTyped, c.legacy) {
			t.Fatalf("typed %T does not match legacy %q", c.typed, c.legacy)
		}
		if c.typed.Error() != string(c.legacy) {
			t.Fatalf("typed %T message %q is not the stable redacted class message", c.typed, c.typed.Error())
		}
		for _, other := range classes {
			if other.legacy == c.legacy {
				continue
			}
			if errors.Is(c.legacy, other.typed) || errors.Is(c.typed, other.legacy) || errors.Is(c.typed, other.typed) {
				t.Fatalf("%q crossed into class %q", c.legacy, other.legacy)
			}
		}
	}
	if !errors.Is(sso.ErrThrottled, sso.UnavailableError{}) || !errors.Is(fmt.Errorf("w: %w", sso.ErrThrottled), sso.UnavailableError{RetryAfter: time.Second}) {
		t.Fatal("throttling is not in the retryable unavailable class")
	}
	for _, c := range classes[:3] {
		if errors.Is(sso.ErrThrottled, c.typed) {
			t.Fatalf("throttling matched typed class %T", c.typed)
		}
	}
	for _, unrelated := range []sso.Error{sso.ErrSensitiveSerialization} {
		for _, c := range classes {
			if errors.Is(unrelated, c.typed) {
				t.Fatalf("%q matched typed class %T", unrelated, c.typed)
			}
		}
	}
	cancelled := fmt.Errorf("work: %w", context.Canceled)
	if errors.Is(cancelled, sso.UnavailableError{}) || errors.Is(sso.UnavailableError{}, context.Canceled) {
		t.Fatal("cancellation folded into unavailability")
	}
}

func TestLegacySentinelsMatchTypedClassesThroughIsOnly(t *testing.T) {
	var unavailable sso.UnavailableError
	var conflict sso.ConflictError
	for _, legacy := range []error{sso.ErrUnavailable, sso.ErrThrottled, fmt.Errorf("w: %w", sso.ErrUnavailable)} {
		if errors.As(legacy, &unavailable) {
			t.Fatalf("errors.As turned legacy %v into a typed value", legacy)
		}
	}
	if errors.As(sso.ErrConflict, &conflict) {
		t.Fatal("errors.As turned a legacy conflict into a typed value")
	}
}

func TestUnavailableErrorCarriesOnlyBoundedRetryGuidance(t *testing.T) {
	guided := sso.UnavailableError{RetryAfter: 30 * time.Second}
	if !errors.Is(guided, sso.UnavailableError{}) || !errors.Is(sso.UnavailableError{}, guided) || !errors.Is(guided, sso.ErrUnavailable) {
		t.Fatal("retry guidance changed the error class")
	}
	var as sso.UnavailableError
	if !errors.As(fmt.Errorf("wrapped: %w", guided), &as) || as.RetryDelay() != 30*time.Second {
		t.Fatal("retry guidance lost through wrapping")
	}
	for _, c := range []struct{ in, want time.Duration }{
		{0, 0}, {-time.Second, 0}, {time.Nanosecond, time.Nanosecond},
		{sso.MaxRetryAfter, sso.MaxRetryAfter}, {sso.MaxRetryAfter + 1, 0},
	} {
		if got := (sso.UnavailableError{RetryAfter: c.in}).RetryDelay(); got != c.want {
			t.Fatalf("RetryDelay(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	if guided.Error() != string(sso.ErrUnavailable) {
		t.Fatal("retry guidance leaked into the message")
	}
}
