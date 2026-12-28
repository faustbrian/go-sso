package saml

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// bindingFixtureResponse builds signedResponseFixture's document with edit
// applied to the literal XML before both signatures are computed, so the
// edited document is still correctly signed. Edits must stay in exclusive
// canonical form.
func bindingFixtureResponse(t *testing.T, key *ecdsa.PrivateKey, edit func(string) string) string {
	t.Helper()
	const algorithm = xmlSignatureECDSAP256
	body := edit(`<a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">member-042</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData InResponseTo="` + fixtureID + `" NotOnOrAfter="2026-11-23T04:03:00Z" Recipient="` + fixtureACS + `"></a:SubjectConfirmationData></a:SubjectConfirmation></a:Subject><a:Conditions NotBefore="2026-11-23T04:00:00Z" NotOnOrAfter="2026-11-23T04:04:00Z"><a:AudienceRestriction><a:Audience>` + fixtureSP + `</a:Audience></a:AudienceRestriction></a:Conditions><a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement>`)
	status := edit(`<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></p:StatusCode></p:Status>`)
	assertionIssuer := `<a:Issuer>` + fixtureIdP + `</a:Issuer>`
	assertionOpen := edit(`<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion" IssueInstant="2026-11-23T04:00:30Z" Version="2.0">`)
	assertionContent := body + `</a:Assertion>`
	assertion := assertionOpen + assertionIssuer + fixtureSignature(t, "_assertion", algorithm, key, assertionOpen+assertionIssuer+assertionContent) + assertionContent
	responseOpen := `<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" Destination="` + fixtureACS + `" ID="_response" InResponseTo="` + fixtureID + `" IssueInstant="2026-11-23T04:00:30Z" Version="2.0">`
	responseIssuer := `<a:Issuer xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion">` + fixtureIdP + `</a:Issuer>`
	responseContent := status + assertion + `</p:Response>`
	return responseOpen + responseIssuer + fixtureSignature(t, "_response", algorithm, key, responseOpen+responseIssuer+responseContent) + responseContent
}

func bindingFixtureProfile(t *testing.T) (POSTResponseProfile, *ecdsa.PrivateKey, POSTResponseInput) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certTime := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: certTime.Add(-time.Hour), NotAfter: certTime.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP, AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{cert}})
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 11, 23, 4, 0, 0, 0, time.UTC)
	return profile, key, POSTResponseInput{RequestID: fixtureID, IssuedAt: issued, Now: issued.Add(time.Minute), ExpiresAt: issued.Add(5 * time.Minute)}
}

func replaceOnce(t *testing.T, old, new string) func(string) string {
	return func(s string) string { return strings.Replace(s, old, new, 1) }
}

// Every signed response whose binding deviates from the profile is refused
// with ErrInvalidInput and no evidence; the unedited fixture is accepted.
func TestPOSTResponseBindingRefusesDeviations(t *testing.T) {
	profile, key, input := bindingFixtureProfile(t)
	accepted := input
	accepted.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(bindingFixtureResponse(t, key, func(s string) string { return s })))
	if _, err := profile.Validate(t.Context(), accepted); err != nil {
		t.Fatal("the unedited binding fixture was refused", err)
	}
	const (
		nameID       = `<a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">member-042</a:NameID>`
		authn        = `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session">`
		authnContext = `<a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement>`
		conditions   = `<a:Conditions NotBefore="2026-11-23T04:00:00Z" NotOnOrAfter="2026-11-23T04:04:00Z">`
		audience     = `<a:AudienceRestriction><a:Audience>` + fixtureSP + `</a:Audience></a:AudienceRestriction>`
		confirmation = `<a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`
		statusCode   = `<p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></p:StatusCode>`
	)
	for _, tc := range []struct {
		name string
		edit func(string) string
	}{
		{"status with a message", replaceOnce(t, statusCode+`</p:Status>`, statusCode+`<p:StatusMessage>ok</p:StatusMessage></p:Status>`)},
		{"extension beside the status", replaceOnce(t, `<p:Status>`, `<p:Extensions></p:Extensions><p:Status>`)},
		{"conditions before the subject", func(s string) string {
			if !strings.HasPrefix(s, `<a:Subject>`) {
				return s
			}
			subjectEnd := strings.Index(s, `</a:Subject>`) + len(`</a:Subject>`)
			conditionsEnd := strings.Index(s, `</a:Conditions>`) + len(`</a:Conditions>`)
			return s[subjectEnd:conditionsEnd] + s[:subjectEnd] + s[conditionsEnd:]
		}},
		{"advice after the statements", replaceOnce(t, authnContext, authnContext+`<a:Advice></a:Advice>`)},
		{"conditions that begin after they end", replaceOnce(t, conditions, `<a:Conditions NotBefore="2026-11-23T04:05:00Z" NotOnOrAfter="2026-11-23T04:04:00Z">`)},
		{"conditions without restrictions", replaceOnce(t, audience, ``)},
		{"a condition that is not an audience restriction", replaceOnce(t, audience, audience+`<a:OneTimeUse></a:OneTimeUse>`)},
		{"an audience restriction without audiences", replaceOnce(t, audience, audience+`<a:AudienceRestriction></a:AudienceRestriction>`)},
		{"an audience that is not text", replaceOnce(t, `<a:Audience>`+fixtureSP+`</a:Audience>`, `<a:Audience>`+fixtureSP+`</a:Audience><a:Audience><a:Issuer>x</a:Issuer></a:Audience>`)},
		{"a restriction holding a non-audience element", replaceOnce(t, `<a:Audience>`+fixtureSP+`</a:Audience>`, `<a:Audience>`+fixtureSP+`</a:Audience><a:Issuer>x</a:Issuer>`)},
		{"an audience with an attribute", replaceOnce(t, `<a:Audience>`+fixtureSP+`</a:Audience>`, `<a:Audience Id="x">`+fixtureSP+`</a:Audience>`)},
		{"a second audience restriction without the SP", replaceOnce(t, audience, audience+`<a:AudienceRestriction><a:Audience>https://other.example/sp</a:Audience></a:AudienceRestriction>`)},
		{"subject with a third part", replaceOnce(t, `</a:Subject>`, confirmation+`<a:SubjectConfirmationData></a:SubjectConfirmationData></a:SubjectConfirmation></a:Subject>`)},
		{"name qualifier of another IdP", replaceOnce(t, nameID, `<a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="urn:example:other-idp">member-042</a:NameID>`)},
		{"SP name qualifier of another SP", replaceOnce(t, nameID, `<a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" SPNameQualifier="https://other.example/sp">member-042</a:NameID>`)},
		{"unknown name ID attribute", replaceOnce(t, nameID, `<a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" SPProvidedID="extra">member-042</a:NameID>`)},
		{"namespaced name ID attribute", replaceOnce(t, nameID, `<a:NameID xmlns:x="urn:example:extension" Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" x:extra="1">member-042</a:NameID>`)},
		{"blank name ID", replaceOnce(t, `>member-042<`, `>   <`)},
		{"holder-of-key confirmation", replaceOnce(t, confirmation, `<a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key">`)},
		{"confirmation without data", replaceOnce(t, `<a:SubjectConfirmationData InResponseTo="`+fixtureID+`" NotOnOrAfter="2026-11-23T04:03:00Z" Recipient="`+fixtureACS+`"></a:SubjectConfirmationData>`, ``)},
		{"authentication in the future", replaceOnce(t, authn, `<a:AuthnStatement AuthnInstant="2026-11-23T05:00:00Z" SessionIndex="member-session">`)},
		{"namespaced authentication attribute", replaceOnce(t, authn, `<a:AuthnStatement xmlns:x="urn:example:extension" AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session" x:extra="1">`)},
		{"empty session index", replaceOnce(t, authn, `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="">`)},
		{"session ending before authentication", replaceOnce(t, authn, `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session" SessionNotOnOrAfter="2026-11-23T03:58:00Z">`)},
		{"unknown authentication attribute", replaceOnce(t, authn, `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session" Unknown="1">`)},
		{"a second assertion issuer", replaceOnce(t, `<a:Subject>`, `<a:Issuer>`+fixtureIdP+`</a:Issuer><a:Subject>`)},
		{"a name ID over the subject limit", replaceOnce(t, `>member-042<`, `>`+strings.Repeat("m", 513)+`<`)},
		{"more signatures than the profile allows", replaceOnce(t, authnContext, authnContext+strings.Repeat(`<a:AttributeStatement><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Signature></a:AttributeStatement>`, 3))},
		{"assertion issued in the future", replaceOnce(t, `ID="_assertion" IssueInstant="2026-11-23T04:00:30Z"`, `ID="_assertion" IssueInstant="2026-11-23T05:00:30Z"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := input
			candidate.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(bindingFixtureResponse(t, key, tc.edit)))
			result, err := profile.Validate(t.Context(), candidate)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatal("a deviating binding was not refused as invalid input", err)
			}
			if _, err := result.Evidence(); err == nil {
				t.Fatal("a refused binding returned evidence")
			}
		})
	}
}

// A remote session expiry bounds the evidence when it comes first.
func TestPOSTResponseSessionExpiryBoundsEvidence(t *testing.T) {
	profile, key, input := bindingFixtureProfile(t)
	input.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(bindingFixtureResponse(t, key, replaceOnce(t,
		`<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session">`,
		`<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session" SessionNotOnOrAfter="2026-11-23T04:02:00Z">`))))
	result, err := profile.Validate(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := result.Evidence()
	if err != nil || !evidence.ValidUntil.Equal(time.Date(2026, 11, 23, 4, 2, 0, 0, time.UTC).Add(profile.skew)) {
		t.Fatal("the remote session expiry did not bound the evidence", err, evidence.ValidUntil)
	}
}

// A document that is not XML is refused before any signature work.
func TestPOSTResponseRefusesANonXMLDocument(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	input.SAMLResponse = base64.StdEncoding.EncodeToString([]byte("not xml at all"))
	if result, err := profile.Validate(t.Context(), input); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a non-XML document was not refused as invalid input", err)
	} else if _, err := result.Evidence(); err == nil {
		t.Fatal("a refused document returned evidence")
	}
}

// A caller cancelled at any of validation's cancellation checks gets its
// cancellation and no evidence; once every check has passed, the response
// validates.
func TestPOSTResponseCancellationAtEveryCheck(t *testing.T) {
	profile, key, input := bindingFixtureProfile(t)
	input.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(bindingFixtureResponse(t, key, func(s string) string { return s })))
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("validation never completed")
		}
		result, err := profile.Validate(&cancelsAfter{Context: t.Context(), n: n}, input)
		if err == nil {
			if _, err := result.Evidence(); err != nil {
				t.Fatal("a completed validation returned no evidence", err)
			}
			return
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatal("a cancellation at check", n, "was reported as", err)
		}
		if _, err := result.Evidence(); err == nil {
			t.Fatal("a cancelled validation returned evidence")
		}
	}
}

// Exclusive canonicalization drops comments, so a comment inserted into the
// signed NameID after signing still verifies. The subject must then be
// refused rather than read as the text before or after the comment
// (CVE-2017-11427).
func TestPOSTResponseRefusesACommentSplitNameID(t *testing.T) {
	profile, key, input := bindingFixtureProfile(t)
	signed := bindingFixtureResponse(t, key, func(s string) string { return s })
	split := strings.Replace(signed, `>member-042<`, `>member-<!--x-->042<`, 1)
	if split == signed {
		t.Fatal("the fixture lacks the signed NameID")
	}
	input.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(split))
	result, err := profile.Validate(t.Context(), input)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a comment-split NameID was not refused as invalid input", err)
	}
	if _, err := result.Evidence(); err == nil {
		t.Fatal("a comment-split NameID returned evidence")
	}
}
