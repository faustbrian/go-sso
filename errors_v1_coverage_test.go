package sso_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-sso"
)

// customWrap is a native wrapper type around a bare sentinel.
type customWrap struct{ err error }

func (w customWrap) Error() string { return "native wrap" }
func (w customWrap) Unwrap() error { return w.err }

// Mapping a throttled or wrapped native error keeps a cause whose own text and
// type survive, without the bare sentinel that would match a sibling variant;
// a join of only bare sentinels keeps no cause, and a join with no sentinel is
// kept unchanged.
func TestV1MappingCauses(t *testing.T) {
	throttled := sso.DomainChallengeV1Error(sso.ErrThrottled)
	if cause := errors.Unwrap(throttled); cause == nil || cause.Error() != string(sso.ErrThrottled) || !errors.Is(throttled, sso.ErrThrottled) {
		t.Fatal("a throttled cause lost its identity", cause)
	}
	wrapped := sso.DomainChallengeV1Error(customWrap{err: sso.ErrForbidden})
	var native customWrap
	if !errors.As(wrapped, &native) || native.Error() != "native wrap" {
		t.Fatal("a native wrapper type did not survive mapping")
	}
	cause := errors.Unwrap(wrapped)
	if cause == nil || cause.Error() != "native wrap" {
		t.Fatal("the wrapper cause lost its text", cause)
	}
	as := cause.(interface{ As(any) bool })
	var other error
	if as.As(nil) || as.As(&other) {
		t.Fatal("the wrapper cause filled a nil or interface target")
	}
	if cause := errors.Unwrap(sso.DomainChallengeV1Error(errors.Join(sso.ErrInvalidInput, sso.ErrInvalidInput))); cause != nil {
		t.Fatal("a join of bare sentinels kept a cause", cause)
	}
	plain := errors.Join(errors.New("first"), errors.New("second"))
	mapped := sso.DomainChallengeV1Error(errors.Join(sso.ErrConflict, plain))
	if !errors.Is(mapped, plain) {
		t.Fatal("an unchanged join was not kept")
	}
}

// The unavailable sentinel matches its typed class root.
func TestUnavailableSentinelMatchesItsClassRoot(t *testing.T) {
	if !errors.Is(sso.ErrUnavailable, sso.UnavailableError{}) {
		t.Fatal("the unavailable sentinel did not match its class root")
	}
}
