package saml

import (
	"errors"
	"strings"
	"testing"

	sso "github.com/faustbrian/go-sso"
)

// Mapping refuses a provider ID outside its grammar, and every selected
// attribute statement or value outside the closed scalar profile.
func TestPOSTResponseAttributeMappingRefusals(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	profile, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP, AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	provider, mapping := responseAttributeMappingFixture(t)
	spaced := provider
	spaced.ID = "test provider"
	if _, err := profile.WithAssertionMapping(spaced, mapping); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a provider ID with a space was accepted", err)
	}
	selected, err := profile.WithAssertionMapping(provider, mapping)
	if err != nil {
		t.Fatal(err)
	}
	const xsi = `xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`
	for _, tc := range []struct{ name, xml string }{
		{"empty statement", `<a:AttributeStatement></a:AttributeStatement>`},
		{"attribute without a name", responseAttributeStatement(`<a:Attribute><a:AttributeValue>x</a:AttributeValue></a:Attribute>`)},
		{"namespaced attribute property", responseAttributeStatement(`<a:Attribute xmlns:x="urn:example:extension" Name="mail" x:extra="1"><a:AttributeValue>x</a:AttributeValue></a:Attribute>`)},
		{"unknown name format", responseAttributeStatement(`<a:Attribute Name="mail" NameFormat="urn:example:format"><a:AttributeValue>x</a:AttributeValue></a:Attribute>`)},
		{"unknown attribute property", responseAttributeStatement(`<a:Attribute Extra="1" Name="mail"><a:AttributeValue>x</a:AttributeValue></a:Attribute>`)},
		{"value with a non-schema attribute", responseAttributeStatement(`<a:Attribute Name="mail"><a:AttributeValue Extra="1">x</a:AttributeValue></a:Attribute>`)},
		{"nil that is not a boolean", responseAttributeStatement(`<a:Attribute Name="mail"><a:AttributeValue ` + xsi + ` xsi:nil="maybe"></a:AttributeValue></a:Attribute>`)},
		{"unknown schema attribute", responseAttributeStatement(`<a:Attribute Name="mail"><a:AttributeValue ` + xsi + ` xsi:schemaLocation="x">x</a:AttributeValue></a:Attribute>`)},
		{"unqualified schema type", responseAttributeStatement(`<a:Attribute Name="mail"><a:AttributeValue ` + xsi + ` xsi:type="string">x</a:AttributeValue></a:Attribute>`)},
		{"value over the scalar bound", responseAttributeStatement(`<a:Attribute Name="mail"><a:AttributeValue>` + strings.Repeat("m", maximumSAMLScalarBytes+1) + `</a:AttributeValue></a:Attribute>`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xml := signedResponseFixture(t, key, fixtureID, fixtureIdP, fixtureSP, fixtureACS, "_assertion", true, tc.xml)
			result, err := selected.Validate(t.Context(), responseAttributeInput(xml))
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatal("a deviating attribute was not refused as invalid input", err)
			}
			if _, err := result.ProtocolAssertion(); err == nil {
				t.Fatal("a refused attribute produced a protocol assertion")
			}
		})
	}
}

// Exclusive canonicalization drops comments, so a comment inserted into a
// signed value after signing still verifies and must not change the value.
func TestPOSTResponseAttributeCommentDoesNotChangeTheSignedValue(t *testing.T) {
	key, certificate := idpResponseSigningFixture(t)
	profile, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP, AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	provider, mapping := responseAttributeMappingFixture(t)
	selected, err := profile.WithAssertionMapping(provider, mapping)
	if err != nil {
		t.Fatal(err)
	}
	xml := signedResponseFixture(t, key, fixtureID, fixtureIdP, fixtureSP, fixtureACS, "_assertion", true,
		responseAttributeStatement(`<a:Attribute Name="mail"><a:AttributeValue>member@example.test</a:AttributeValue></a:Attribute>`))
	xml = strings.Replace(xml, `>member@example.test<`, `>member@<!--unsigned note-->example.test<`, 1)
	result, err := selected.Validate(t.Context(), responseAttributeInput(xml))
	if err != nil {
		t.Fatal("a response with an inserted comment was refused", err)
	}
	assertion, err := result.ProtocolAssertion()
	if err != nil {
		t.Fatal(err)
	}
	assertResponseAttribute(t, assertion, "mail", sso.AttributeValue, stringPointer("member@example.test"), nil, provider)
}
