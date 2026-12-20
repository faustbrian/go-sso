package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

const selectedSAMLAuthenticationContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

func TestSAMLAuthenticationContextWithLogoutSubjectRequiresExactObservation(t *testing.T) {
	for _, observed := range []string{selectedSAMLAuthenticationContext, "urn:example:other", ""} {
		t.Run(observed, func(t *testing.T) {
			verified := samlLogoutSubjectFixture()
			verified.Evidence.AuthenticationContextClassRef = observed
			input := SAMLResponseVerificationInput{RequiredAuthenticationContext: selectedSAMLAuthenticationContext,
				IdentityProviderEntityID: "urn:original:idp", SPEntityID: "urn:original:sp", Now: verified.Evidence.ValidUntil.Add(-time.Minute)}
			sp := &ProviderSAMLLoginCompletionService{verifyLogoutSubject: func(context.Context, SAMLResponseVerificationInput) (SAMLVerifiedLoginResponse, error) {
				return verified, nil
			}}
			idp := &ProviderSAMLIDPAdmissionService{verifyLogoutSubject: func(context.Context, SAMLIDPResponseVerificationInput) (SAMLVerifiedLoginResponse, error) {
				return verified, nil
			}}
			check := func(got SAMLVerifiedLoginResponse, err error) {
				t.Helper()
				if observed == selectedSAMLAuthenticationContext {
					if err != nil || got != verified {
						t.Error("same signed class changed original logout subject evidence", err)
					}
				} else if !errors.Is(err, sso.ErrForbidden) || got != (SAMLVerifiedLoginResponse{}) {
					t.Error("logout-subject verifier bypassed exact signed class", err)
				}
			}
			check(sp.verifyLoginResponse(t.Context(), input))
			check(idp.verifyLoginResponse(t.Context(), SAMLIDPResponseVerificationInput{RequiredAuthenticationContext: input.RequiredAuthenticationContext,
				IdentityProviderEntityID: input.IdentityProviderEntityID, SPEntityID: input.SPEntityID, Now: input.Now}))
		})
	}
}

func TestSAMLAuthenticationContextRequiresExactVerifiedObservation(t *testing.T) {
	for _, observed := range []string{selectedSAMLAuthenticationContext, "urn:example:other", ""} {
		t.Run(observed, func(t *testing.T) {
			verify := func(context.Context, SAMLResponseVerificationInput) (SAMLVerifiedResponse, error) {
				return SAMLVerifiedResponse{SubjectFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", AuthenticationContextClassRef: observed}, nil
			}
			s := &ProviderSAMLLoginCompletionService{verify: verify}
			input := SAMLResponseVerificationInput{RequiredAuthenticationContext: selectedSAMLAuthenticationContext}
			got, err := s.verifyLoginResponse(t.Context(), input)
			if observed == selectedSAMLAuthenticationContext {
				if err != nil || got.Evidence.AuthenticationContextClassRef != observed {
					t.Fatal("same exact signed class was not retained", err)
				}
			} else if !errors.Is(err, sso.ErrForbidden) || got != (SAMLVerifiedLoginResponse{}) {
				t.Error("selected signed context accepted absent or foreign observation", err)
			}
			input.RequiredAuthenticationContext = ""
			if _, err := s.verifyLoginResponse(t.Context(), input); err != nil {
				t.Fatal("unselected default imposed a class requirement", err)
			}
			idp := &ProviderSAMLIDPAdmissionService{verify: func(context.Context, SAMLIDPResponseVerificationInput) (SAMLVerifiedResponse, error) {
				return verify(t.Context(), input)
			}}
			idpGot, idpErr := idp.verifyLoginResponse(t.Context(), SAMLIDPResponseVerificationInput{RequiredAuthenticationContext: selectedSAMLAuthenticationContext})
			if observed == selectedSAMLAuthenticationContext {
				if idpErr != nil || idpGot.Evidence.AuthenticationContextClassRef != observed {
					t.Fatal("unsolicited admission lost same signed class", idpErr)
				}
			} else if !errors.Is(idpErr, sso.ErrForbidden) || idpGot != (SAMLVerifiedLoginResponse{}) {
				t.Fatal("unsolicited admission accepted absent or foreign signed context", idpErr)
			}
		})
	}
}

func TestSAMLAuthenticationContextConfigurationAndOriginalBinding(t *testing.T) {
	profile := samlLoginProfileConfiguration()
	profile.RequiredAuthenticationContext = selectedSAMLAuthenticationContext
	if got, err := normalizeStaticSAMLLoginProfile(profile); err != nil || got != profile {
		t.Fatal("valid exact context could not be selected", err)
	}
	for _, invalid := range []string{"relative", "urn:example:with space", "urn:example:%invalid"} {
		candidate := profile
		candidate.RequiredAuthenticationContext = invalid
		if _, err := normalizeStaticSAMLLoginProfile(candidate); !errors.Is(err, sso.ErrInvalidInput) {
			t.Error("malformed required context entered installed configuration", err)
		}
	}
	service := &ProviderLoginService{saml: &providerSAMLStart{profiles: map[sso.ProviderID]StaticSAMLLoginProfile{profile.ProviderID: profile}}}
	phase := &providerLoginPhase{service: service, protocol: providerProtocolSAML}
	input := providerLoginStartInput{ProviderID: profile.ProviderID, ProviderVersion: profile.ProviderVersion, Generation: profile.CredentialGeneration,
		MappingVersion: profile.MappingVersion, ProtocolRedirectURI: profile.TrustedOrigin + "/saml2/" + string(profile.ProviderID) + "/acs",
		SAMLRequiredAuthenticationContext: selectedSAMLAuthenticationContext}
	input.Proof.OrganizationID, input.Proof.Domain = profile.OrganizationID, profile.Domain
	if !phase.matchesConfiguredStart(input) {
		t.Fatal("same original signed-context selection did not match")
	}
	input.SAMLRequiredAuthenticationContext = ""
	if phase.matchesConfiguredStart(input) {
		t.Fatal("recovering a selected original start silently removed its class requirement")
	}
}
