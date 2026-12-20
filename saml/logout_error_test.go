package saml_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestLogoutErrorPreservesExactLocalRevocationAndCause(t *testing.T) {
	for _, local := range []saml.LocalRevocation{
		{SessionID: "selected-local-session", Version: 7},
		{SessionID: "selected-local-session", Version: 7, Committed: true},
		{SessionID: "selected-local-session", Version: 7, ReconciliationRequired: true},
	} {
		for _, cause := range []error{sso.ErrForbidden, sso.ErrUnavailable, context.DeadlineExceeded, context.Canceled} {
			wrapped := fmt.Errorf("consumer: %w", saml.LogoutError{LocalRevocation: local, Cause: cause})
			projected, ok := errors.AsType[saml.LogoutError](wrapped)
			if !ok || projected.LocalRevocation != local || !errors.Is(wrapped, cause) {
				t.Fatal("post-selection error lost exact outcome or original classification")
			}
		}
	}
}

func TestLogoutErrorFormattingNeverRevealsSessionOrCause(t *testing.T) {
	sensitive := "private-session-and-provider-error"
	failure := saml.LogoutError{LocalRevocation: saml.LocalRevocation{SessionID: sensitive, Version: 2, Committed: true}, Cause: errors.New(sensitive)}
	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(verb, failure), sensitive) {
			t.Fatal("logout error exposed selected session or provider cause")
		}
	}
	if strings.Contains(failure.Error(), sensitive) || strings.Contains(failure.LogValue().String(), sensitive) {
		t.Fatal("logout error diagnostic exposed custody")
	}
	if wire, err := json.Marshal(failure); len(wire) != 0 || !errors.Is(err, saml.ErrSensitiveSerialization) {
		t.Fatal("logout error serialized authority")
	}
	if wire, err := failure.MarshalText(); len(wire) != 0 || !errors.Is(err, saml.ErrSensitiveSerialization) {
		t.Fatal("logout error text serialized authority")
	}
}

func TestInvalidLogoutRequestCannotProjectALocalSession(t *testing.T) {
	var invalid error = saml.InvalidLogoutRequestError{}
	if !errors.Is(invalid, saml.ErrInvalidInput) || !errors.Is(invalid, sso.ErrInvalidInput) {
		t.Fatal("invalid logout request lost input classification")
	}
	if _, selected := errors.AsType[saml.LogoutError](invalid); selected {
		t.Fatal("pre-selection invalid request fabricated a local revocation")
	}
}
