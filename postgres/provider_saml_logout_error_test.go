package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestSAMLLogoutOutcomeErrorCannotEraseSelectedProjection(t *testing.T) {
	for _, local := range []saml.LocalRevocation{
		{SessionID: "original-session", Version: 3},
		{SessionID: "original-session", Version: 3, Committed: true},
		{SessionID: "original-session", Version: 3, ReconciliationRequired: true},
	} {
		for _, cause := range []error{sso.ErrInvalidInput, sso.ErrForbidden, sso.ErrUnavailable, context.Canceled, context.DeadlineExceeded, identity.UnknownCommitError{}} {
			err := samlLogoutOutcomeError(local, cause)
			projected, ok := errors.AsType[saml.LogoutError](err)
			if !ok || projected.LocalRevocation != local || !errors.Is(err, cause) {
				t.Fatal("selected error lost projection or cause")
			}
			if _, invalid := errors.AsType[saml.InvalidLogoutRequestError](err); invalid {
				t.Fatal("post-selection error was mislabeled as pre-selection invalid")
			}
		}
		if samlLogoutOutcomeError(local, nil) != nil {
			t.Fatal("successful local outcome manufactured an error")
		}
	}
}

func TestSAMLLogoutOutcomeErrorDoesNotInventPreselectionAuthority(t *testing.T) {
	if _, ok := errors.AsType[saml.InvalidLogoutRequestError](samlLogoutOutcomeError(saml.LocalRevocation{}, sso.ErrInvalidInput)); !ok {
		t.Fatal("malformed pre-selection input lacks distinct classification")
	}
	for _, cause := range []error{sso.ErrForbidden, sso.ErrUnavailable, context.Canceled} {
		err := samlLogoutOutcomeError(saml.LocalRevocation{}, cause)
		if !errors.Is(err, cause) {
			t.Fatal("pre-selection error changed cause")
		}
		if _, selected := errors.AsType[saml.LogoutError](err); selected {
			t.Fatal("pre-selection failure fabricated a session")
		}
	}
}
