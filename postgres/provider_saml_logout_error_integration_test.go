//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-sso/saml"
)

func requireNativeSAMLLogoutErrorProjection(t *testing.T, err error, local saml.LocalRevocation) {
	t.Helper()
	projected, ok := errors.AsType[saml.LogoutError](err)
	if !ok || local.Validate() != nil || projected.LocalRevocation != local {
		t.Fatal("post-selection error chain lost the exact authoritative local revocation")
	}
}

func requireNativeSAMLInvalidLogoutRequest(t *testing.T, err error) {
	t.Helper()
	if _, ok := errors.AsType[saml.InvalidLogoutRequestError](err); !ok {
		t.Fatal("pre-selection malformed logout lacks distinct invalid-request error")
	}
	if _, ok := errors.AsType[saml.LogoutError](err); ok {
		t.Fatal("pre-selection malformed logout fabricated selected-session projection")
	}
}
