package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestNativeSAMLNameIDPolicySerializationPreservesLegacyDefaultAndExactSelection(t *testing.T) {
	configured := samlLoginProfileConfiguration()
	legacy := struct {
		ProviderID                                            sso.ProviderID
		OrganizationID                                        organization.ID
		Domain, TrustedOrigin                                 string
		ProviderVersion, CredentialGeneration, MappingVersion uint64
	}{configured.ProviderID, configured.OrganizationID, configured.Domain, configured.TrustedOrigin, configured.ProviderVersion, configured.CredentialGeneration, configured.MappingVersion}
	wire, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	old, err := json.Marshal(legacy)
	if err != nil || !bytes.Equal(wire, old) {
		t.Fatal("default NameID policy changed legacy profile bytes", err)
	}
	configured.NameIDPolicy, err = saml.NewNameIDFormatPolicy([]string{saml.NameIDFormatPersistent})
	if err != nil {
		t.Fatal(err)
	}
	wire, err = json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	var restored StaticSAMLLoginProfile
	if err := json.Unmarshal(wire, &restored); err != nil || restored != configured || restored.NameIDPolicy.Allows(saml.NameIDFormatEmailAddress) {
		t.Fatal("selected native policy became permissive after roundtrip", err)
	}
}

func TestNativeSAMLNameIDPolicyRejectsUnselectedVerifiedFormatBeforeReturningEvidence(t *testing.T) {
	policy, err := saml.NewNameIDFormatPolicy([]string{saml.NameIDFormatPersistent})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{saml.NameIDFormatPersistent, saml.NameIDFormatEmailAddress} {
		t.Run(format, func(t *testing.T) {
			evidence := SAMLVerifiedResponse{ProviderSubject: "original-subject", SubjectFormat: format}
			sp := &ProviderSAMLLoginCompletionService{verify: func(context.Context, SAMLResponseVerificationInput) (SAMLVerifiedResponse, error) {
				return evidence, nil
			}}
			idp := &ProviderSAMLIDPAdmissionService{verify: func(context.Context, SAMLIDPResponseVerificationInput) (SAMLVerifiedResponse, error) {
				return evidence, nil
			}}
			spResult, spErr := sp.verifyLoginResponse(t.Context(), SAMLResponseVerificationInput{NameIDPolicy: policy})
			idpResult, idpErr := idp.verifyLoginResponse(t.Context(), SAMLIDPResponseVerificationInput{NameIDPolicy: policy})
			if format == saml.NameIDFormatPersistent {
				if spErr != nil || idpErr != nil || spResult.Evidence != evidence || idpResult.Evidence != evidence {
					t.Fatal("native policy changed selected signed evidence", spErr, idpErr)
				}
				return
			}
			if !errors.Is(spErr, sso.ErrForbidden) || !errors.Is(idpErr, sso.ErrForbidden) || spResult != (SAMLVerifiedLoginResponse{}) || idpResult != (SAMLVerifiedLoginResponse{}) {
				t.Fatal("native policy returned unselected subject evidence", spErr, idpErr)
			}
			if got, err := sp.verifyLoginResponse(t.Context(), SAMLResponseVerificationInput{}); err != nil || got.Evidence != evidence {
				t.Fatal("default native SP policy changed", err)
			}
			if got, err := idp.verifyLoginResponse(t.Context(), SAMLIDPResponseVerificationInput{}); err != nil || got.Evidence != evidence {
				t.Fatal("default native IdP policy changed", err)
			}
		})
	}
}

func TestNativeSAMLNameIDPolicyRemainsAnImmutableComparableProviderSelection(t *testing.T) {
	configured := samlLoginProfileConfiguration()
	policy, err := saml.NewNameIDFormatPolicy([]string{saml.NameIDFormatPersistent})
	if err != nil {
		t.Fatal(err)
	}
	configured.NameIDPolicy = policy
	got, err := normalizeStaticSAMLLoginProfile(configured)
	if err != nil || got != configured || !got.NameIDPolicy.Allows(saml.NameIDFormatPersistent) || got.NameIDPolicy.Allows(saml.NameIDFormatEmailAddress) {
		t.Fatal("native SP selection lost exact NameID policy", err)
	}
	idp, _, err := normalizeStaticSAMLIDPAdmissionProfile(StaticSAMLIDPAdmissionProfile{Provider: configured, MaximumAge: time.Minute})
	if err != nil || idp.Provider != configured {
		t.Fatal("native IdP selection replaced original SP/provider policy", err)
	}
}
