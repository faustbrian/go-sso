package saml

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestSPProtocolAdapterPreservesSelectedNameIDPolicyAndMappedEvidence(t *testing.T) {
	config, _, encoded := spProtocolAdapterFixture(t)
	for _, format := range []string{NameIDFormatPersistent, NameIDFormatEmailAddress} {
		t.Run(format, func(t *testing.T) {
			policy, err := NewNameIDFormatPolicy([]string{format})
			if err != nil {
				t.Fatal(err)
			}
			selected := config
			selected.ResponseProfile, err = selected.ResponseProfile.WithNameIDFormatPolicy(policy)
			if err != nil {
				t.Fatal(err)
			}
			selected.ResponseProfile, err = selected.ResponseProfile.WithAuthenticationContext(fixtureAuthenticationContext)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := NewSPProtocolAdapter(selected)
			if err != nil {
				t.Fatal(err)
			}
			payload := &spAdapterPayload{Reader: strings.NewReader(encoded)}
			verified, err := adapter.CompleteVerified(t.Context(), sso.ProtocolCallback{Transaction: selected.Transaction, Payload: payload, MaximumBytes: uint64(len(encoded) + 1)})
			if payload.closes != 1 {
				t.Fatal("NameID selection changed payload ownership")
			}
			if format == NameIDFormatEmailAddress {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatal("adapter lost its selected format policy", err)
				}
				if _, err := verified.ProtocolAssertion(); err == nil {
					t.Fatal("denied adapter result exposed mapped authority")
				}
				return
			}
			if err != nil {
				t.Fatal("adapter denied selected persistent format", err)
			}
			assertion, err := verified.ProtocolAssertion()
			if err != nil || assertion.ProviderSubject != "member-042" || string(assertion.ProviderID) != selected.Transaction.ProviderID {
				t.Fatal("NameID selection changed mapped original subject", err)
			}
		})
	}
}

func TestNameIDFormatPolicyJSONRoundTripCannotWidenSelection(t *testing.T) {
	selected, err := NewNameIDFormatPolicy([]string{NameIDFormatPersistent})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	var restored NameIDFormatPolicy
	if err := json.Unmarshal(wire, &restored); err != nil || restored != selected || restored.Allows(NameIDFormatEmailAddress) {
		t.Fatal("serialized NameID policy widened the original selection", err)
	}
	for _, wire := range []string{`[]`, `{}`, `["persistent"]`, `["urn:oasis:names:tc:SAML:2.0:nameid-format:transient"]`, `["` + NameIDFormatPersistent + `","` + NameIDFormatPersistent + `"]`} {
		if err := json.Unmarshal([]byte(wire), &restored); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("invalid serialized policy accepted", err)
		}
		if restored != selected {
			t.Fatal("invalid serialized policy replaced the original selection")
		}
	}
}

func TestNameIDFormatPolicyAcceptsOnlyTheSelectedSignedFormatForBothLoginProfiles(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	sp, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP, AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	idp, err := NewIDPInitiatedPOSTResponseProfile(idpResponseConfigFixture(certificate))
	if err != nil {
		t.Fatal(err)
	}
	formats := []string{NameIDFormatPersistent}
	policy, err := NewNameIDFormatPolicy(formats)
	if err != nil {
		t.Fatal(err)
	}
	formats[0] = NameIDFormatEmailAddress
	selectedSP, err := sp.WithNameIDFormatPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	selectedIDP, err := idp.WithNameIDFormatPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{NameIDFormatPersistent, NameIDFormatEmailAddress} {
		t.Run(format, func(t *testing.T) {
			fixture := newIDPResponseFixture()
			fixture.nameIDFormat = format
			unsolicited := IDPInitiatedPOSTResponseInput{SAMLResponse: signedIDPResponseFixture(t, key, fixture), Now: fixture.responseIssuedAt.Add(30 * time.Second)}
			originalIDP, err := idp.Validate(t.Context(), unsolicited)
			if err != nil {
				t.Fatal("default IdP profile no longer accepts a supported signed format", err)
			}
			originalSubject, err := originalIDP.LogoutSubject()
			if err != nil || originalSubject.SubjectFormat != format || originalSubject.ProviderSubject != "member-042" {
				t.Fatal("default IdP profile rewrote signed NameID custody", err)
			}
			verifiedIDP, idpErr := selectedIDP.Validate(t.Context(), unsolicited)
			fixture.destination, fixture.recipient = fixtureACS, fixtureACS
			fixture.responseCorrelation, fixture.confirmationCorrelation = ` InResponseTo="`+fixtureID+`"`, ` InResponseTo="`+fixtureID+`"`
			correlated := responseAttributeInput("")
			correlated.SAMLResponse = signedIDPResponseFixture(t, key, fixture)
			if _, err := sp.Validate(t.Context(), correlated); err != nil {
				t.Fatal("default SP profile no longer accepts a supported signed format", err)
			}
			verifiedSP, spErr := selectedSP.Validate(t.Context(), correlated)
			if format == NameIDFormatPersistent {
				if spErr != nil || idpErr != nil {
					t.Fatal("selected persistent NameID was denied", spErr, idpErr)
				}
				spSubject, _ := verifiedSP.LogoutSubject()
				idpSubject, _ := verifiedIDP.LogoutSubject()
				if spSubject.SubjectFormat != format || idpSubject.SubjectFormat != format || spSubject.ProviderSubject != "member-042" || idpSubject.ProviderSubject != "member-042" {
					t.Fatal("selected policy rewrote signed NameID custody")
				}
				return
			}
			if !errors.Is(spErr, ErrInvalidInput) || !errors.Is(idpErr, ErrInvalidInput) {
				t.Fatal("persistent-only policy accepted an otherwise valid signed emailAddress NameID", spErr, idpErr)
			}
			if _, err := verifiedSP.Evidence(); err == nil {
				t.Fatal("SP format denial exposed replay evidence")
			}
			if _, err := verifiedIDP.Evidence(); err == nil {
				t.Fatal("IdP format denial exposed replay evidence")
			}
			if _, err := verifiedSP.LogoutSubject(); err == nil {
				t.Fatal("SP format denial exposed logout subject")
			}
			if _, err := verifiedIDP.LogoutSubject(); err == nil {
				t.Fatal("IdP format denial exposed logout subject")
			}
		})
	}
}

func TestNameIDFormatPolicyIsClosedBoundedAndDefaultsRemainUnchanged(t *testing.T) {
	for _, formats := range [][]string{nil, {}, {""}, {"urn:oasis:names:tc:SAML:2.0:nameid-format:transient"}, {"persistent"}, {NameIDFormatPersistent, NameIDFormatPersistent}, {NameIDFormatPersistent, NameIDFormatEmailAddress, NameIDFormatPersistent}} {
		if _, err := NewNameIDFormatPolicy(formats); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("invalid NameID format policy was accepted", err)
		}
	}
	for _, formats := range [][]string{{NameIDFormatPersistent}, {NameIDFormatEmailAddress}, {NameIDFormatPersistent, NameIDFormatEmailAddress}, {NameIDFormatEmailAddress, NameIDFormatPersistent}} {
		policy, err := NewNameIDFormatPolicy(formats)
		if err != nil {
			t.Fatal(err)
		}
		for _, format := range formats {
			if !policy.Allows(format) {
				t.Fatal("selected format missing")
			}
		}
		if policy.Allows("urn:oasis:names:tc:SAML:2.0:nameid-format:transient") {
			t.Fatal("policy allowed transient durable linking")
		}
	}
	var policy NameIDFormatPolicy
	if !policy.Allows(NameIDFormatEmailAddress) || !policy.Allows(NameIDFormatPersistent) || policy.Allows("") {
		t.Fatal("zero policy changed existing closed default")
	}
	if _, err := (POSTResponseProfile{}).WithNameIDFormatPolicy(policy); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("zero SP profile gained NameID authority", err)
	}
	if _, err := (IDPInitiatedPOSTResponseProfile{}).WithNameIDFormatPolicy(policy); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("zero IdP profile gained NameID authority", err)
	}
}
