//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-sso/saml"
)

func TestNativeSAMLIDPLogoutPluralLocalProjection(t *testing.T) {
	assertNativeSAMLIDPLogoutJourney(t, 2)
}

func requireNativeSAMLIDPErrorProjection(t *testing.T, err error, local []saml.LocalRevocation) {
	t.Helper()
	projected, ok := errors.AsType[saml.IDPLogoutError](err)
	if !ok || len(local) == 0 || !reflect.DeepEqual(projected.LocalRevocations, local) {
		t.Fatal("inbound IdP error lost the complete original local session outcome set")
	}
}

func requireNativeSAMLIDPInvalidRequest(t *testing.T, err error) {
	t.Helper()
	if _, invalid := errors.AsType[saml.InvalidLogoutRequestError](err); !invalid {
		t.Fatal("malformed IdP input lost distinct pre-selection invalid request")
	}
	if _, selected := errors.AsType[saml.IDPLogoutError](err); selected {
		t.Fatal("malformed IdP input fabricated selected local sessions")
	}
}
