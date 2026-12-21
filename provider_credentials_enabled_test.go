package sso_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestEnabledCredentialPolicyRequiresAwareValidator(t *testing.T) {
	enabled := sso.NewEnabledNoCredentialOverlapPolicy()
	if err := enabled.ValidateForEnabledProvider(); err != nil {
		t.Fatal("explicit enabled no-overlap selection rejected", err)
	}
	// This is the exact public guard used by existing disabled-only native
	// consumers. New selection must not silently become their old policy.
	if err := enabled.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("legacy disabled consumer accepted enabled rotation policy", err)
	}
	disabled := sso.NewNoCredentialOverlapPolicy()
	if err := disabled.Validate(); err != nil {
		t.Fatal("existing disabled no-overlap policy changed", err)
	}
	if err := disabled.ValidateForEnabledProvider(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("disabled policy selected enabled rotation", err)
	}
	var zero sso.CredentialOverlapPolicy
	if err := zero.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero policy became disabled default", err)
	}
	if err := zero.ValidateForEnabledProvider(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero policy became enabled default", err)
	}
	copy := enabled
	enabled = zero
	if err := enabled.ValidateForEnabledProvider(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("original value did not return to zero selection", err)
	}
	if err := copy.ValidateForEnabledProvider(); err != nil {
		t.Fatal("copied selection retained mutable state", err)
	}
}

func TestEnabledCredentialPolicyRetainsRedactionAndSerializationRefusal(t *testing.T) {
	for _, policy := range []sso.CredentialOverlapPolicy{sso.NewEnabledNoCredentialOverlapPolicy(), sso.NewNoCredentialOverlapPolicy(), {}} {
		if wire, err := json.Marshal(policy); !errors.Is(err, sso.ErrSensitiveSerialization) || len(wire) != 0 {
			t.Fatal("credential policy acquired implicit JSON representation", err)
		}
		if wire, err := policy.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || len(wire) != 0 {
			t.Fatal("credential policy acquired implicit text representation", err)
		}
		if text := fmt.Sprintf("%+v", policy); !strings.Contains(text, "(redacted)") {
			t.Fatal("credential policy exposed private selection")
		}
	}
}
