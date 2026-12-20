package saml

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

const fixtureAuthenticationContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

// Core §2.7.2.2 identifies the signed class reference. It does not order
// classes or establish a local authentication-strength policy.
func TestPOSTResponseAuthenticationContextRequiresExactSignedClass(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	original, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP,
		AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := original.WithAuthenticationContext(fixtureAuthenticationContext)
	if err != nil {
		t.Fatal(err)
	}
	input := responseAttributeInput(signedResponseFixture(t, key, fixtureID, fixtureIdP, fixtureSP, fixtureACS, "_assertion", true))
	result, err := selected.Validate(t.Context(), input)
	if err != nil {
		t.Fatal("selected exact signed authentication context was denied", err)
	}
	if got, err := result.AuthenticationContextClassRef(); err != nil || got != fixtureAuthenticationContext {
		t.Error("verified result lost the signed context", err)
	}
	if evidence, err := result.Evidence(); err != nil || evidence.AuthenticationContextClassRef != fixtureAuthenticationContext {
		t.Error("detached native evidence lost the exact signed context", err)
	}
	different, err := original.WithAuthenticationContext("urn:example:authentication:other")
	if err != nil {
		t.Fatal(err)
	}
	denied, err := different.Validate(t.Context(), input)
	if !errors.Is(err, ErrInvalidInput) {
		t.Error("unlisted signed context was accepted", err)
	}
	assertDeniedAuthenticationContext(t, denied)
	if result, err := original.Validate(t.Context(), input); err != nil {
		t.Fatal("selection mutated the original unrestricted profile", err)
	} else if got, err := result.AuthenticationContextClassRef(); err != nil || got != fixtureAuthenticationContext {
		t.Fatal("unrestricted profile lost the exact observation", err)
	}

	raw, err := base64.StdEncoding.DecodeString(input.SAMLResponse)
	if err != nil {
		t.Fatal(err)
	}
	input.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), fixtureAuthenticationContext, "urn:example:authentication:other", 1)))
	denied, err = different.Validate(t.Context(), input)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("modified context was accepted without its original signature", err)
	}
	assertDeniedAuthenticationContext(t, denied)
}

func TestIDPInitiatedResponseAuthenticationContextIsExplicitAndExact(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	original, err := NewIDPInitiatedPOSTResponseProfile(idpResponseConfigFixture(certificate))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := original.WithAuthenticationContext(fixtureAuthenticationContext)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newIDPResponseFixture()
	input := IDPInitiatedPOSTResponseInput{SAMLResponse: signedIDPResponseFixture(t, key, fixture), Now: fixture.responseIssuedAt.Add(30 * time.Second)}
	result, err := selected.Validate(t.Context(), input)
	if err != nil {
		t.Fatal("selected unsolicited signed context was denied", err)
	}
	if got, err := result.AuthenticationContextClassRef(); err != nil || got != fixtureAuthenticationContext {
		t.Error("unsolicited result lost exact signed context", err)
	}
	different, err := original.WithAuthenticationContext("urn:example:authentication:other")
	if err != nil {
		t.Fatal(err)
	}
	denied, err := different.Validate(t.Context(), input)
	if !errors.Is(err, ErrInvalidInput) {
		t.Error("unlisted unsolicited signed context was accepted", err)
	}
	if got, err := denied.AuthenticationContextClassRef(); !errors.Is(err, ErrInvalidInput) || got != "" {
		t.Fatal("denied unsolicited result disclosed context", err)
	}
	if _, err := denied.Evidence(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("denied unsolicited result disclosed replay evidence", err)
	}
}

func assertDeniedAuthenticationContext(t *testing.T, denied VerifiedPOSTResponse) {
	t.Helper()
	if got, err := denied.AuthenticationContextClassRef(); !errors.Is(err, ErrInvalidInput) || got != "" {
		t.Fatal("denied result disclosed context", err)
	}
	if _, err := denied.Evidence(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("denied result disclosed replay evidence", err)
	}
	if _, err := denied.ProtocolAssertion(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("denied result disclosed mapped assertion", err)
	}
}

func TestAuthenticationContextSelectionRejectsInvalidConfiguration(t *testing.T) {
	_, certificate := idpResponseSigningFixture(t)
	profile, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP,
		AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	for _, classRef := range []string{"", " ", "relative-context", "urn:context:with space", "urn:context:\n", "urn:context:\xff", "urn:context:%GG", strings.Repeat("u", maximumEndpointBytes+1)} {
		if _, err := profile.WithAuthenticationContext(classRef); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("invalid authentication context selection was accepted", err)
		}
	}
	for _, classRef := range []string{"urn:" + strings.Repeat("c", maximumEndpointBytes-4), "https://context.example/authn#exact"} {
		if _, err := profile.WithAuthenticationContext(classRef); err != nil {
			t.Fatal("bounded absolute context reference was denied", err)
		}
	}
	if _, err := (POSTResponseProfile{}).WithAuthenticationContext(fixtureAuthenticationContext); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("zero SP profile accepted a context selection", err)
	}
	if _, err := (IDPInitiatedPOSTResponseProfile{}).WithAuthenticationContext(fixtureAuthenticationContext); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("zero unsolicited profile accepted a context selection", err)
	}
	assertDeniedAuthenticationContext(t, VerifiedPOSTResponse{})
	if got, err := (VerifiedIDPInitiatedPOSTResponse{}).AuthenticationContextClassRef(); !errors.Is(err, ErrInvalidInput) || got != "" {
		t.Fatal("zero unsolicited result disclosed context", err)
	}
}

func TestAuthenticationContextSelectionRejectsMissingOrAmbiguousSignedClass(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	sp, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP,
		AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	sp, err = sp.WithAuthenticationContext(fixtureAuthenticationContext)
	if err != nil {
		t.Fatal(err)
	}
	idp, err := NewIDPInitiatedPOSTResponseProfile(idpResponseConfigFixture(certificate))
	if err != nil {
		t.Fatal(err)
	}
	idp, err = idp.WithAuthenticationContext(fixtureAuthenticationContext)
	if err != nil {
		t.Fatal(err)
	}
	class := `<a:AuthnContextClassRef>` + fixtureAuthenticationContext + `</a:AuthnContextClassRef>`
	for _, tc := range []struct{ name, context string }{
		{"missing context", ""},
		{"missing class", `<a:AuthnContext></a:AuthnContext>`},
		{"empty class", `<a:AuthnContext><a:AuthnContextClassRef></a:AuthnContextClassRef></a:AuthnContext>`},
		{"different class", `<a:AuthnContext><a:AuthnContextClassRef>urn:example:different</a:AuthnContextClassRef></a:AuthnContext>`},
		{"no normalization", `<a:AuthnContext><a:AuthnContextClassRef>` + strings.ToUpper(fixtureAuthenticationContext) + `</a:AuthnContextClassRef></a:AuthnContext>`},
		{"duplicate class", `<a:AuthnContext>` + class + class + `</a:AuthnContext>`},
		{"declaration instead of class", `<a:AuthnContext><a:AuthnContextDeclRef>urn:example:declaration</a:AuthnContextDeclRef></a:AuthnContext>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newIDPResponseFixture()
			fixture.authenticationContextXML = tc.context
			input := IDPInitiatedPOSTResponseInput{SAMLResponse: signedIDPResponseFixture(t, key, fixture), Now: fixture.responseIssuedAt.Add(30 * time.Second)}
			denied, err := idp.Validate(t.Context(), input)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatal("invalid signed unsolicited context was accepted", err)
			}
			if got, err := denied.AuthenticationContextClassRef(); !errors.Is(err, ErrInvalidInput) || got != "" {
				t.Fatal("denied unsolicited context disclosed evidence", err)
			}
			fixture.destination, fixture.recipient = fixtureACS, fixtureACS
			fixture.responseCorrelation, fixture.confirmationCorrelation = ` InResponseTo="`+fixtureID+`"`, ` InResponseTo="`+fixtureID+`"`
			spInput := responseAttributeInput("")
			spInput.SAMLResponse = signedIDPResponseFixture(t, key, fixture)
			correlated, err := sp.Validate(t.Context(), spInput)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatal("invalid signed correlated context was accepted", err)
			}
			assertDeniedAuthenticationContext(t, correlated)
		})
	}
}

func TestSPProtocolAdapterEnforcesSelectedAuthenticationContext(t *testing.T) {
	config, _, encoded := spProtocolAdapterFixture(t)
	for _, tc := range []struct{ name, classRef string }{
		{"exact class", fixtureAuthenticationContext},
		{"different class", "urn:example:authentication:other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := config
			var err error
			selected.ResponseProfile, err = config.ResponseProfile.WithAuthenticationContext(tc.classRef)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := NewSPProtocolAdapter(selected)
			if err != nil {
				t.Fatal(err)
			}
			payload := &spAdapterPayload{Reader: strings.NewReader(encoded)}
			verified, err := adapter.CompleteVerified(t.Context(), sso.ProtocolCallback{
				Transaction: selected.Transaction, Payload: payload, MaximumBytes: uint64(len(encoded) + 1),
			})
			if payload.closes != 1 {
				t.Fatal("context policy changed payload ownership")
			}
			if tc.classRef != fixtureAuthenticationContext {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatal("adapter accepted an unlisted signed context", err)
				}
				assertDeniedAuthenticationContext(t, verified)
				return
			}
			if err != nil {
				t.Fatal("adapter denied the selected signed context", err)
			}
			if got, err := verified.AuthenticationContextClassRef(); err != nil || got != fixtureAuthenticationContext {
				t.Fatal("adapter lost the exact verified context", err)
			}
			assertion, err := verified.ProtocolAssertion()
			if err != nil || string(assertion.ProviderID) != selected.Transaction.ProviderID ||
				assertion.OrganizationID != selected.Transaction.OrganizationID {
				t.Fatal("context selection changed the admitted mapping scope", err)
			}
		})
	}
}
