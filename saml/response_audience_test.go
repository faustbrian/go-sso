package saml

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Core §2.5.1.4: an audience may satisfy any value within a restriction,
// but every restriction must independently permit the configured SP.
func TestSignedPOSTResponseAudienceRestrictions(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	sp, err := NewPOSTResponseProfile(POSTResponseConfig{
		SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP,
		AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate},
	})
	if err != nil {
		t.Fatal(err)
	}
	idp, err := NewIDPInitiatedPOSTResponseProfile(idpResponseConfigFixture(certificate))
	if err != nil {
		t.Fatal(err)
	}
	const other = "https://other.example/sp"
	for _, profile := range []string{"SP initiated", "IdP initiated"} {
		t.Run(profile, func(t *testing.T) {
			for _, tc := range []struct {
				name         string
				restrictions [][]string
				accepted     bool
			}{
				{"existing singleton", [][]string{{fixtureSP}}, true},
				{"first audience matches", [][]string{{fixtureSP, other}}, true},
				{"last audience matches", [][]string{{other, fixtureSP}}, true},
				{"middle audience matches", [][]string{{other, fixtureSP, "https://third.example/sp"}}, true},
				{"every singleton restriction matches", [][]string{{fixtureSP}, {fixtureSP}}, true},
				{"every mixed restriction matches", [][]string{{other, fixtureSP}, {fixtureSP, "https://third.example/sp"}}, true},
				{"singleton mismatch", [][]string{{other}}, false},
				{"no audience matches", [][]string{{other, "https://third.example/sp"}}, false},
				{"later restriction does not match", [][]string{{fixtureSP}, {other}}, false},
				{"earlier restriction does not match", [][]string{{other}, {fixtureSP}}, false},
				{"missing restrictions", nil, false},
				{"empty restriction", [][]string{{}}, false},
				{"empty later restriction", [][]string{{fixtureSP}, {}}, false},
				{"empty audience", [][]string{{""}}, false},
				{"empty audience after match", [][]string{{fixtureSP, ""}}, false},
				{"audience differs by trailing slash", [][]string{{fixtureSP + "/"}}, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fixture := newIDPResponseFixture()
					validUntil := fixture.responseIssuedAt.Add(2 * time.Minute)
					if profile == "SP initiated" {
						fixture.destination, fixture.recipient = fixtureACS, fixtureACS
						fixture.responseCorrelation = ` InResponseTo="` + fixtureID + `"`
						fixture.confirmationCorrelation = fixture.responseCorrelation
						validUntil = time.Date(2026, 11, 23, 4, 3, 0, 0, time.UTC)
					}
					encoded := signedAudienceConditionsFixture(t, key, fixture, tc.restrictions)
					now := fixture.responseIssuedAt.Add(30 * time.Second)
					var evidence POSTResponseEvidence
					var validationErr, evidenceErr, logoutErr error
					if profile == "SP initiated" {
						result, err := sp.Validate(t.Context(), POSTResponseInput{
							SAMLResponse: encoded, RequestID: fixtureID,
							IssuedAt:  fixture.responseIssuedAt.Add(-30 * time.Second),
							ExpiresAt: fixture.responseIssuedAt.Add(5 * time.Minute), Now: now,
						})
						validationErr = err
						evidence, evidenceErr = result.Evidence()
						_, logoutErr = result.LogoutSubject()
					} else {
						result, err := idp.Validate(t.Context(), IDPInitiatedPOSTResponseInput{SAMLResponse: encoded, Now: now})
						validationErr = err
						evidence, evidenceErr = result.Evidence()
						_, logoutErr = result.LogoutSubject()
					}
					if !tc.accepted {
						if !errors.Is(validationErr, ErrInvalidInput) {
							t.Fatal("audience condition denial did not return ErrInvalidInput", validationErr)
						}
						if !errors.Is(evidenceErr, ErrInvalidInput) || !errors.Is(logoutErr, ErrInvalidInput) || evidence != (POSTResponseEvidence{}) {
							t.Fatal("audience condition denial returned usable evidence")
						}
						return
					}
					if validationErr != nil || evidenceErr != nil || logoutErr != nil {
						t.Fatal("valid dual-signed audience conditions were rejected", validationErr, evidenceErr, logoutErr)
					}
					if evidence.ResponseID != fixture.responseID || evidence.AssertionID != fixture.assertionID ||
						evidence.ProviderSubject != "member-042" || evidence.SubjectFormat != samlPersistentNameID ||
						evidence.SessionIndex != "member-session" || !evidence.AssertionExpiresAt.Equal(fixture.conditionsExpiresAt) ||
						!evidence.ValidUntil.Equal(validUntil) {
						t.Fatal("audience selection changed the exact signed subject, replay pair or validity cutoff")
					}
				})
			}
		})
	}
}

// Like the installed signed fixtures, canonical targets are literal XML and
// both signatures are created after all condition values have been selected.
func signedAudienceConditionsFixture(t *testing.T, key *ecdsa.PrivateKey, f idpResponseFixture, restrictions [][]string) string {
	t.Helper()
	var conditions strings.Builder
	fmt.Fprintf(&conditions, `<a:Conditions NotBefore="2026-11-23T04:00:00Z" NotOnOrAfter="%s">`, f.conditionsExpiresAt.Format(time.RFC3339Nano))
	for _, audiences := range restrictions {
		conditions.WriteString(`<a:AudienceRestriction>`)
		for _, audience := range audiences {
			fmt.Fprintf(&conditions, `<a:Audience>%s</a:Audience>`, audience)
		}
		conditions.WriteString(`</a:AudienceRestriction>`)
	}
	conditions.WriteString(`</a:Conditions>`)
	const algorithm = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	assertionOpen := fmt.Sprintf(`<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" IssueInstant="%s" Version="2.0">`, f.assertionID, f.assertionIssuedAt.Format(time.RFC3339Nano))
	assertionIssuer := `<a:Issuer>` + f.assertionIssuer + `</a:Issuer>`
	subject := fmt.Sprintf(`<a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">member-042</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData%s NotOnOrAfter="2026-11-23T04:03:00Z" Recipient="%s"></a:SubjectConfirmationData></a:SubjectConfirmation></a:Subject>`, f.confirmationCorrelation, f.recipient)
	authentication := `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement>`
	assertionContent := subject + conditions.String() + authentication + `</a:Assertion>`
	assertion := assertionOpen + assertionIssuer + fixtureSignature(t, f.assertionID, algorithm, key, assertionOpen+assertionIssuer+assertionContent) + assertionContent
	responseOpen := fmt.Sprintf(`<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" Destination="%s" ID="%s"%s IssueInstant="%s" Version="2.0">`, f.destination, f.responseID, f.responseCorrelation, f.responseIssuedAt.Format(time.RFC3339Nano))
	responseIssuer := `<a:Issuer xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion">` + f.responseIssuer + `</a:Issuer>`
	responseContent := `<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></p:StatusCode></p:Status>` + assertion + `</p:Response>`
	response := responseOpen + responseIssuer + fixtureSignature(t, f.responseID, algorithm, key, responseOpen+responseIssuer+responseContent) + responseContent
	return base64.StdEncoding.EncodeToString([]byte(response))
}
