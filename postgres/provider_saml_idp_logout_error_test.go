package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestSAMLIDPLogoutOutcomeErrorOwnsCompleteSnapshotAndPreservesCause(t *testing.T) {
	for _, cause := range []error{sso.ErrInvalidInput, sso.ErrForbidden, sso.ErrUnavailable, context.Canceled, context.DeadlineExceeded, identity.UnknownCommitError{}} {
		local := []saml.LocalRevocation{{SessionID: "original-first-session", Version: 4, ReconciliationRequired: true}, {SessionID: "original-second-session", Version: 11, ReconciliationRequired: true}}
		err := samlIDPLogoutOutcomeError(local, cause)
		projected, ok := errors.AsType[saml.IDPLogoutError](err)
		if !ok || !reflect.DeepEqual(projected.LocalRevocations, local) || !errors.Is(err, cause) {
			t.Fatal("plural error lost exact local set or cause")
		}
		local[0].Version++
		if projected.LocalRevocations[0].Version != 4 {
			t.Fatal("returned result mutation changed the error snapshot")
		}
		if _, invalid := errors.AsType[saml.InvalidLogoutRequestError](err); invalid {
			t.Fatal("selected plural outcome was mislabeled as pre-selection invalid")
		}
	}
}

func TestSAMLIDPLogoutOutcomeErrorCannotInventPreselectionSessions(t *testing.T) {
	if samlIDPLogoutOutcomeError(nil, nil) != nil {
		t.Fatal("success manufactured an error")
	}
	if _, invalid := errors.AsType[saml.InvalidLogoutRequestError](samlIDPLogoutOutcomeError(nil, sso.ErrInvalidInput)); !invalid {
		t.Fatal("malformed request lost distinct pre-selection error")
	}
	for _, cause := range []error{sso.ErrForbidden, sso.ErrUnavailable, context.Canceled} {
		err := samlIDPLogoutOutcomeError(nil, cause)
		if !errors.Is(err, cause) {
			t.Fatal("pre-selection error changed cause")
		}
		if _, selected := errors.AsType[saml.IDPLogoutError](err); selected {
			t.Fatal("pre-selection error fabricated selected session set")
		}
	}
}
