package saml

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/knroy/go-xml/v2/xdm"
)

const (
	mutationStatus      = `<p:Status><p:StatusCode Value="` + samlStatusSuccess + `"></p:StatusCode></p:Status>`
	mutationSignature   = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Signature>`
	mutationAssertionNS = `xmlns:a="` + samlAssertionNS + `"`
	mutationAuthn       = `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="member-session">`
	mutationAuthnRest   = `<a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement>`
	mutationConditions  = `<a:Conditions NotBefore="2026-11-23T04:00:00Z" NotOnOrAfter="2026-11-23T04:04:00Z"><a:AudienceRestriction><a:Audience>` + fixtureSP + `</a:Audience></a:AudienceRestriction></a:Conditions>`
	mutationSubject     = `<a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">member-042</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData InResponseTo="` + fixtureID + `" NotOnOrAfter="2026-11-23T04:03:00Z" Recipient="` + fixtureACS + `"></a:SubjectConfirmationData></a:SubjectConfirmation></a:Subject>`
)

// mutationAssertion is the binding fixture's assertion with an empty
// signature element, for the binding checks, which do not verify signatures.
func mutationAssertion(edit func(string) string) string {
	return edit(`<a:Assertion ` + mutationAssertionNS + ` ID="_assertion" IssueInstant="2026-11-23T04:00:30Z" Version="2.0">` +
		`<a:Issuer>` + fixtureIdP + `</a:Issuer>` + mutationSignature + mutationSubject + mutationConditions + mutationAuthn + mutationAuthnRest + `</a:Assertion>`)
}

func mutationNode(t *testing.T, document string) *xdm.Node {
	t.Helper()
	return parseSignatureFixture(t, document)
}

func mutationBinding(input POSTResponseInput) postResponseBinding {
	return postResponseBinding{requestID: input.RequestID, issuedAt: input.IssuedAt, expiresAt: input.ExpiresAt, now: input.Now}
}

func keep(s string) string { return s }

// The response must hold exactly an issuer, a signature, a successful status
// with no attributes and an attribute-only, childless success code, and the
// assertion.
func TestResponseAssertionShape(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	binding := mutationBinding(input)
	responseWith := func(status, assertion string) string {
		return `<p:Response xmlns:p="` + samlProtocolNS + `" Destination="` + fixtureACS + `" ID="_response" InResponseTo="` + fixtureID + `" IssueInstant="2026-11-23T04:00:30Z" Version="2.0">` +
			`<a:Issuer ` + mutationAssertionNS + `>` + fixtureIdP + `</a:Issuer>` + mutationSignature + status + assertion + `</p:Response>`
	}
	response := func(status string) string { return responseWith(status, mutationAssertion(keep)) }
	// Three well-formed leading parts without the assertion are refused
	// without reading a fourth.
	if profile.responseAssertion(mutationNode(t, responseWith(mutationStatus, ``)), binding) != nil {
		t.Fatal("a response without an assertion was accepted")
	}
	if profile.responseAssertion(mutationNode(t, response(mutationStatus)), binding) == nil {
		t.Fatal("the fixture response was refused")
	}
	for name, status := range map[string]string{
		"no status":                ``,
		"status with an attribute": `<p:Status Foo="x"><p:StatusCode Value="` + samlStatusSuccess + `"></p:StatusCode></p:Status>`,
		"code with an attribute":   `<p:Status><p:StatusCode Foo="x" Value="` + samlStatusSuccess + `"></p:StatusCode></p:Status>`,
		"code with a nested code":  `<p:Status><p:StatusCode Value="` + samlStatusSuccess + `"><p:StatusCode Value="` + samlStatusSuccess + `"></p:StatusCode></p:StatusCode></p:Status>`,
	} {
		if profile.responseAssertion(mutationNode(t, response(status)), binding) != nil {
			t.Errorf("a response with %s was accepted", name)
		}
	}
}

// The assertion takes exactly three attributes, version 2.0, an issue time
// inside the request window and its five parts in order.
func TestBindAssertionShape(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	binding := mutationBinding(input)
	if _, ok := profile.bindAssertion(mutationNode(t, mutationAssertion(keep)), binding); !ok {
		t.Fatal("the fixture assertion was refused")
	}
	replace := func(original, adjusted string) func(string) string {
		return func(s string) string {
			if !strings.Contains(s, original) {
				t.Fatal("fixture lacks", original)
			}
			return strings.Replace(s, original, adjusted, 1)
		}
	}
	for name, edit := range map[string]func(string) string{
		"an extra attribute":     replace(` ID="_assertion"`, ` Extra="1" ID="_assertion"`),
		"version 2.1":            replace(`Version="2.0"`, `Version="2.1"`),
		"an early issue time":    replace(`IssueInstant="2026-11-23T04:00:30Z"`, `IssueInstant="2026-11-23T03:59:00Z"`),
		"another first part":     replace(`<a:Issuer>`+fixtureIdP+`</a:Issuer>`, `<a:Advice></a:Advice>`),
		"another second part":    replace(mutationSignature, `<a:Advice></a:Advice>`),
		"no authentication part": replace(mutationAuthn+mutationAuthnRest, ``),
	} {
		if _, ok := profile.bindAssertion(mutationNode(t, mutationAssertion(edit)), binding); ok {
			t.Errorf("an assertion with %s was accepted", name)
		}
	}
}

// Conditions take exactly their two time attributes, and every restriction
// is an attribute-free AudienceRestriction.
func TestBindConditionsShape(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	wrap := func(conditions string) *xdm.Node {
		return mutationNode(t, `<r `+mutationAssertionNS+`>`+conditions+`</r>`).FirstChild()
	}
	if _, ok := profile.bindConditions(wrap(mutationConditions), input.Now); !ok {
		t.Fatal("the fixture conditions were refused")
	}
	for name, conditions := range map[string]string{
		"an extra attribute":            strings.Replace(mutationConditions, `<a:Conditions `, `<a:Conditions Extra="1" `, 1),
		"a restriction of another name": strings.Replace(strings.Replace(mutationConditions, `<a:AudienceRestriction>`, `<a:Advice>`, 1), `</a:AudienceRestriction>`, `</a:Advice>`, 1),
		"a restriction attribute":       strings.Replace(mutationConditions, `<a:AudienceRestriction>`, `<a:AudienceRestriction Id="x">`, 1),
	} {
		if _, ok := profile.bindConditions(wrap(conditions), input.Now); ok {
			t.Errorf("conditions with %s were accepted", name)
		}
	}
}

// The subject needs both its parts, and its confirmation data no children.
func TestBindSubjectShape(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	binding := mutationBinding(input)
	wrap := func(subject string) *xdm.Node {
		return mutationNode(t, `<r `+mutationAssertionNS+`>`+subject+`</r>`).FirstChild()
	}
	if _, _, ok := profile.bindSubject(wrap(mutationSubject), binding); !ok {
		t.Fatal("the fixture subject was refused")
	}
	nameOnly := mutationSubject[:strings.Index(mutationSubject, "<a:SubjectConfirmation ")] + `</a:Subject>`
	withChild := strings.Replace(mutationSubject, `></a:SubjectConfirmationData>`, `><a:Advice></a:Advice></a:SubjectConfirmationData>`, 1)
	for name, subject := range map[string]string{"only a name ID": nameOnly, "confirmation data with a child": withChild} {
		if _, _, ok := profile.bindSubject(wrap(subject), binding); ok {
			t.Errorf("a subject with %s was accepted", name)
		}
	}
}

// A session index of exactly 2048 bytes is accepted, and a session that ends
// before authentication is refused even inside the clock skew.
func TestBindAuthnStatementBounds(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	profile.skew = 3 * time.Minute
	wrap := func(open string) *xdm.Node {
		return mutationNode(t, `<r `+mutationAssertionNS+`>`+open+mutationAuthnRest+`</r>`).FirstChild()
	}
	long := `<a:AuthnStatement AuthnInstant="2026-11-23T03:59:00Z" SessionIndex="` + strings.Repeat("s", maximumEndpointBytes) + `">`
	if index, _, ok := profile.bindAuthnStatement(wrap(long), input.Now); !ok || len(index) != maximumEndpointBytes {
		t.Fatal("a 2048-byte session index was refused")
	}
	now := input.Now.UTC().Format(time.RFC3339)
	early := input.Now.Add(-time.Second).UTC().Format(time.RFC3339)
	ended := `<a:AuthnStatement AuthnInstant="` + now + `" SessionIndex="s" SessionNotOnOrAfter="` + early + `">`
	if _, _, ok := profile.bindAuthnStatement(wrap(ended), input.Now); ok {
		t.Fatal("a session ending before authentication was accepted")
	}
}

// A requested response may be issued up to the skew before the request.
func TestIssueCutoffAllowsSkewBeforeTheRequest(t *testing.T) {
	profile, _, input := bindingFixtureProfile(t)
	profile.skew = 3 * time.Minute
	instant := input.IssuedAt.Add(-time.Minute).UTC().Format(time.RFC3339)
	node := mutationNode(t, `<r IssueInstant="`+instant+`"></r>`)
	if _, ok := profile.issueCutoff(node, mutationBinding(input)); !ok {
		t.Fatal("an issue time inside the skew before the request was refused")
	}
}

// SAML times are UTC "Z" strings of at most 64 bytes in years 1 to 9999.
func TestSAMLTimeBounds(t *testing.T) {
	for raw, want := range map[string]bool{
		"2026-01-01T00:00:00." + strings.Repeat("1", 43) + "Z": true,
		"2026-01-01T00:00:00+00:00":                            false,
		"0000-01-01T00:00:00Z":                                 false,
	} {
		if _, ok := parseSAMLTime(raw); ok != want {
			t.Errorf("%q: parsed %t, want %t", raw, ok, want)
		}
	}
	for at, want := range map[time.Time]bool{
		time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC):         true,
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC): true,
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC):     false,
	} {
		if validSAMLTime(at) != want {
			t.Errorf("%v: valid %t, want %t", at, !want, want)
		}
	}
	for name, data := range map[string]verifiedPOSTResponseData{
		"no assertion ID": {assertionIssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
		"no issue time":   {evidence: POSTResponseEvidence{AssertionID: "_assertion"}},
	} {
		if _, err := data.signedAssertionIssuedAt(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("a result with %s returned an issue time: %v", name, err)
		}
	}
}

// POST decoding bounds the encoded form at 4 MiB and the decoded document at
// 1 MiB, with line breaks ignored and strict errors refused.
func TestDecodePOSTResponseBounds(t *testing.T) {
	padded := func(data string, size int) string { return data + strings.Repeat("\n", size-len(data)) }
	if decoded, err := decodePOSTResponse(padded("QUJD", maximumPOSTBase64Bytes)); err != nil || string(decoded) != "ABC" {
		t.Fatal("a 4 MiB encoding was refused", err)
	}
	if _, err := decodePOSTResponse(padded("QUJD", maximumPOSTBase64Bytes+1)); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an encoding past 4 MiB was accepted", err)
	}
	exact := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", maximumSAMLXMLBytes)))
	if decoded, err := decodePOSTResponse(exact); err != nil || len(decoded) != maximumSAMLXMLBytes {
		t.Fatal("a 1 MiB document was not decoded whole", len(decoded), err)
	}
	for _, encoded := range []string{"@@@@", "QUJD@@@@"} {
		if decoded, err := decodePOSTResponse(encoded); !errors.Is(err, ErrInvalidInput) || decoded != nil {
			t.Fatalf("%q was decoded: %v", encoded, err)
		}
	}
}

// IdP entity IDs refuse an unparseable URI and an empty network host, and
// accept a host without a path.
func TestSAMLIdPEntityIDShapes(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://idp.example":  true,
		"https://[idp.example": false,
		"https:///path":        false,
	} {
		if samlIdPEntityID(raw) != want {
			t.Errorf("%q: accepted %t, want %t", raw, !want, want)
		}
	}
}

// IDs are unique across ID, Id and xml:id only; four signatures are allowed.
func TestUniqueSAMLDocumentIDsScope(t *testing.T) {
	const ns = `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`
	for document, want := range map[string]bool{
		`<r ` + ns + `>` + strings.Repeat(`<ds:Signature></ds:Signature>`, 4) + `</r>`: true,
		`<r id="1 2"></r>`:                            true,
		`<r xml:lang="en us"></r>`:                    true,
		`<r><a xml:id="x"></a><b xml:id="x"></b></r>`: false,
	} {
		if uniqueSAMLDocumentIDs(mutationNode(t, document)) != want {
			t.Errorf("%s: unique %t, want %t", document, !want, want)
		}
	}
}

// The issuer accepts no attribute or exactly the entity Format.
func TestMatchIssuerAttributes(t *testing.T) {
	profile, _, _ := bindingFixtureProfile(t)
	for issuer, want := range map[string]bool{
		`<a:Issuer>` + fixtureIdP + `</a:Issuer>`:                                                                   true,
		`<a:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">` + fixtureIdP + `</a:Issuer>`:         true,
		`<a:Issuer Foo="x">` + fixtureIdP + `</a:Issuer>`:                                                           false,
		`<a:Issuer Foo="x" Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">` + fixtureIdP + `</a:Issuer>`: false,
	} {
		if profile.matchIssuer(mutationNode(t, `<r `+mutationAssertionNS+`>`+issuer+`</r>`)) != want {
			t.Errorf("%s: matched %t, want %t", issuer, !want, want)
		}
	}
	if value, ok := samlSimpleText(mutationNode(t, `<r>`+strings.Repeat("v", maximumEndpointBytes)+`</r>`), maximumEndpointBytes); !ok || len(value) != maximumEndpointBytes {
		t.Fatal("text of exactly the limit was refused")
	}
}

// requestFixtureResponse is the binding fixture answering requestID, which
// both the response and the bearer confirmation carry, signed after the
// substitution so the signatures still verify.
func requestFixtureResponse(t *testing.T, key *ecdsa.PrivateKey, requestID string) string {
	t.Helper()
	const algorithm = xmlSignatureECDSAP256
	body := strings.ReplaceAll(mutationSubject, fixtureID, requestID) + mutationConditions + mutationAuthn + mutationAuthnRest
	assertionIssuer := `<a:Issuer>` + fixtureIdP + `</a:Issuer>`
	assertionOpen := `<a:Assertion ` + mutationAssertionNS + ` ID="_assertion" IssueInstant="2026-11-23T04:00:30Z" Version="2.0">`
	assertionContent := body + `</a:Assertion>`
	assertion := assertionOpen + assertionIssuer + fixtureSignature(t, "_assertion", algorithm, key, assertionOpen+assertionIssuer+assertionContent) + assertionContent
	responseOpen := `<p:Response xmlns:p="` + samlProtocolNS + `" Destination="` + fixtureACS + `" ID="_response" InResponseTo="` + requestID + `" IssueInstant="2026-11-23T04:00:30Z" Version="2.0">`
	responseIssuer := `<a:Issuer ` + mutationAssertionNS + `>` + fixtureIdP + `</a:Issuer>`
	responseContent := mutationStatus + assertion + `</p:Response>`
	return responseOpen + responseIssuer + fixtureSignature(t, "_response", algorithm, key, responseOpen+responseIssuer+responseContent) + responseContent
}

// Validate refuses each input fault on its own, before reading the response.
func TestPOSTResponseValidateRefusesEachInputFault(t *testing.T) {
	profile, key, input := bindingFixtureProfile(t)
	input.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(bindingFixtureResponse(t, key, keep)))
	if _, err := profile.Validate(t.Context(), input); err != nil {
		t.Fatal("the fixture was refused", err)
	}
	// A response answering a request ID that is not an NCName verifies and
	// binds, so only the input check can refuse it.
	invalid := input
	invalid.RequestID = "1-not-an-ncname"
	invalid.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(requestFixtureResponse(t, key, invalid.RequestID)))
	if _, err := profile.Validate(t.Context(), invalid); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a request ID that is not an NCName validated", err)
	}
	control := input
	control.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(requestFixtureResponse(t, key, fixtureID)))
	if _, err := profile.Validate(t.Context(), control); err != nil {
		t.Fatal("the request fixture's control was refused", err)
	}
	unsigned := profile
	unsigned.signing = nil
	if _, err := unsigned.Validate(t.Context(), input); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a profile without signing keys validated", err)
	}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := profile.Validate(nil, input); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a nil context validated", err)
	}
	for name, change := range map[string]func(*POSTResponseInput){
		"zero issue time":      func(i *POSTResponseInput) { i.IssuedAt = time.Time{} },
		"now at the expiry":    func(i *POSTResponseInput) { i.Now = i.ExpiresAt },
		"now before the issue": func(i *POSTResponseInput) { i.Now = i.IssuedAt.Add(-time.Second) },
	} {
		candidate := input
		change(&candidate)
		if _, err := profile.Validate(t.Context(), candidate); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("an input with %s validated: %v", name, err)
		}
	}
}
