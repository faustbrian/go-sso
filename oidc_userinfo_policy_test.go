package sso_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestOIDCUserInfoAttributePreservesDistinctValidatedSource(t *testing.T) {
	value := "display name"
	attribute, err := sso.NewVerifiedAttribute(sso.VerifiedAttributeSpec{Name: "name", Presence: sso.AttributeValue, StringValue: &value,
		Provenance: sso.AttributeProvenance{ProviderID: "provider", ProviderProfileVersion: 3, Issuer: "https://issuer.example", Source: sso.AttributeSource("oidc-userinfo")}})
	if err != nil {
		t.Fatal("validated UserInfo observation cannot retain its distinct provenance", err)
	}
	spec, err := attribute.Spec()
	if err != nil || spec.Provenance.Source != sso.AttributeSource("oidc-userinfo") {
		t.Fatal("UserInfo was relabeled as signed ID-token evidence", err)
	}
}

func TestOIDCUserInfoPolicyIsExplicitImmutableAndCannotWidenMapping(t *testing.T) {
	names := []string{"email", "email_verified", "name"}
	p, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: names})
	if err != nil || !p.Enabled() || p.ValidateIssuer("https://issuer.example") != nil {
		t.Fatal("explicit same-origin UserInfo policy rejected", err)
	}
	names[0] = "groups"
	spec, _ := p.Spec()
	if spec.Claims[0] != "email" || p.Allows("groups") {
		t.Fatal("caller changed frozen UserInfo selection")
	}
	if p.ValidateIssuer("https://foreign.example") == nil || !errors.Is(p.ValidateMapping(sso.AttributeMappingSpec{SubjectClaim: "sub"}), sso.ErrInvalidInput) {
		t.Fatal("UserInfo gained foreign issuer or unmapped claims")
	}
	for _, bad := range []sso.OIDCUserInfoPolicySpec{
		{Endpoint: "http://issuer.example/userinfo", Method: "GET", Claims: []string{"name"}},
		{Endpoint: "https://issuer.example/userinfo?access_token=x", Method: "GET", Claims: []string{"name"}},
		{Endpoint: "https://issuer.example/userinfo", Method: "POST", Claims: []string{"name"}},
		{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"sub"}},
		{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"name", "name"}},
	} {
		if _, err := sso.NewOIDCUserInfoPolicy(bad); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("unsupported UserInfo policy admitted", err)
		}
	}
}

func TestOIDCUserInfoMixedAssertionRequiresExactSelectedOrigins(t *testing.T) {
	policy, _ := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"name"}})
	value := "display name"
	signedSpec := sso.VerifiedAttributeSpec{Name: "email", Presence: sso.AttributeNull, Provenance: sso.AttributeProvenance{ProviderID: "provider", ProviderProfileVersion: 3, Issuer: "https://issuer.example", Source: sso.AttributeSourceOIDCIDToken}}
	userInfoSpec := sso.VerifiedAttributeSpec{Name: "name", Presence: sso.AttributeValue, StringValue: &value, Provenance: signedSpec.Provenance}
	userInfoSpec.Provenance.Source = sso.AttributeSourceOIDCUserInfo
	signed, _ := sso.NewVerifiedAttribute(signedSpec)
	userInfo, _ := sso.NewVerifiedAttribute(userInfoSpec)
	assertion := sso.ProtocolAssertion{ProviderID: "provider", OrganizationID: "org", ProviderSubject: "subject", ProviderProfileVersion: 3, MappingVersion: 1, Attributes: []sso.VerifiedAttribute{signed, userInfo}, OIDCUserInfo: policy}
	if assertion.Validate() != nil {
		t.Fatal("selected same-origin OIDC source pair rejected")
	}
	assertion.Attributes = []sso.VerifiedAttribute{userInfo, signed}
	if assertion.Validate() != nil {
		t.Fatal("selected origin pair depends on attribute order")
	}
	for _, test := range []struct {
		name   string
		change func(*sso.ProtocolAssertion, *sso.VerifiedAttributeSpec)
	}{
		{"not selected", func(a *sso.ProtocolAssertion, _ *sso.VerifiedAttributeSpec) {
			a.OIDCUserInfo = sso.OIDCUserInfoPolicy{}
		}},
		{"foreign issuer", func(_ *sso.ProtocolAssertion, s *sso.VerifiedAttributeSpec) {
			s.Provenance.Issuer = "https://foreign.example"
		}},
		{"same origin different issuer", func(_ *sso.ProtocolAssertion, s *sso.VerifiedAttributeSpec) {
			s.Provenance.Issuer = "https://issuer.example/other"
		}},
		{"OAuth source", func(_ *sso.ProtocolAssertion, s *sso.VerifiedAttributeSpec) {
			s.Provenance.Source = sso.AttributeSourceOAuthIdentityEndpoint
		}},
		{"SAML source", func(_ *sso.ProtocolAssertion, s *sso.VerifiedAttributeSpec) {
			s.Provenance.Source = sso.AttributeSourceSAMLAssertion
		}},
		{"unselected name", func(_ *sso.ProtocolAssertion, s *sso.VerifiedAttributeSpec) { s.Name = "groups" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed, observation := assertion, userInfoSpec
			test.change(&changed, &observation)
			attribute, err := sso.NewVerifiedAttribute(observation)
			if err != nil {
				t.Fatal(err)
			}
			changed.Attributes = []sso.VerifiedAttribute{signed, attribute}
			if changed.Validate() == nil {
				t.Fatal("selected OIDC pair widened unrelated provenance")
			}
		})
	}
}
