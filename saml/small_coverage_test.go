package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// The zero NameID policy encodes as null and decodes back from null; an
// oversized document or a nil receiver is refused.
func TestNameIDFormatPolicyJSONDefault(t *testing.T) {
	data, err := (NameIDFormatPolicy{}).MarshalJSON()
	if err != nil || string(data) != "null" {
		t.Fatal("the default policy did not encode as null", string(data), err)
	}
	selected, err := NewNameIDFormatPolicy([]string{samlPersistentNameID})
	if err != nil {
		t.Fatal(err)
	}
	if err := selected.UnmarshalJSON([]byte("null")); err != nil || selected != (NameIDFormatPolicy{}) {
		t.Fatal("null did not restore the default policy", err)
	}
	if err := selected.UnmarshalJSON([]byte(`["` + strings.Repeat("x", 300) + `"]`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an oversized policy document was decoded", err)
	}
	var missing *NameIDFormatPolicy
	if err := missing.UnmarshalJSON([]byte("null")); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a nil receiver decoded a policy", err)
	}
}

// The unverified request hint refuses a nil context, and reports a
// cancellation at any of its checks with no hint.
func TestUnverifiedRequestHintCancellation(t *testing.T) {
	key, _ := idpResponseSigningFixture(t)
	encoded := base64.StdEncoding.EncodeToString([]byte(signedResponseFixture(t, key, fixtureID, fixtureIdP, fixtureSP, fixtureACS, "_assertion", true)))
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if hint, err := UnverifiedPOSTResponseRequestID(nil, encoded); !errors.Is(err, ErrInvalidInput) || hint != "" {
		t.Fatal("a nil context returned a hint", err)
	}
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("the hint was never read")
		}
		hint, err := UnverifiedPOSTResponseRequestID(&cancelsAfter{Context: context.Background(), n: n}, encoded)
		if err == nil {
			if hint != fixtureID {
				t.Fatal("the hint changed", hint)
			}
			return
		}
		if !errors.Is(err, context.Canceled) || hint != "" {
			t.Fatal("a cancellation at check", n, "returned", hint, err)
		}
	}
}

// An IdP-initiated profile refuses signing certificates the response verifier
// refuses.
func TestIDPInitiatedProfileRefusesInvalidSigningCertificates(t *testing.T) {
	config := idpResponseConfigFixture([]byte("not a certificate"))
	if _, err := NewIDPInitiatedPOSTResponseProfile(config); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an invalid signing certificate was accepted", err)
	}
}
