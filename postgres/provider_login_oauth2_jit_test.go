package postgres

import (
	"errors"
	"testing"
	"time"

	identifier "github.com/faustbrian/go-identifier/v2"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
)

func TestOAuth2JITOrganizationUpdateKeepsExactOAuth2SessionProjection(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	record := func(method string, version uint64) session.Session {
		return providerLoginLinkTestSession(t, now, func(spec *session.SessionSpec) {
			spec.Version, spec.FamilyVersion = 1, 1
			spec.IssuedAt, spec.LastActivityAt = now, now
			spec.Authentication.Proof.Method = method
			spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = now, now.Add(time.Minute)
			vector, err := spec.Authority.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			vector.Session.Version, vector.SessionFamily.Version = 1, 1
			vector.ActiveOrganizationID = "org-selected"
			vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization:tenant:org-selected", Version: version}}
			vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor:tenant:member", Version: 1}}
			spec.Authority, err = session.NewAuthoritySnapshot(vector)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	oauth2 := record("sso-oauth2", 2)
	oidc := record("sso-oidc", 2)
	if _, err := sessionpg.SSOOAuth2SigninSessionFields(oauth2); err != nil {
		t.Fatal("ordinary OAuth2 session fixture is not supported", err)
	}
	if _, err := sessionpg.SSOOIDCSigninSessionFields(oidc); err != nil {
		t.Fatal("ordinary OIDC session fixture is not supported", err)
	}
	t.Run("exact OAuth2 update", func(t *testing.T) {
		if !equalProviderOAuth2JITSession(oauth2, oauth2) {
			t.Fatal("selected OAuth2 organization update rejects its exact supported session")
		}
	})
	t.Run("changed bound organization", func(t *testing.T) {
		if equalProviderOAuth2JITSession(oauth2, record("sso-oauth2", 3)) {
			t.Fatal("selected OAuth2 organization update accepted changed session authority")
		}
	})
	t.Run("no OIDC relabelling", func(t *testing.T) {
		if equalProviderOAuth2JITSession(oidc, oidc) || equalProviderOAuth2JITSession(oauth2, oidc) {
			t.Fatal("selected OAuth2 organization update accepted an OIDC session")
		}
	})
	t.Run("OIDC remains distinct", func(t *testing.T) {
		if !equalProviderLoginSession(oidc, oidc) || equalProviderLoginSession(oauth2, oauth2) {
			t.Fatal("existing OIDC session comparison changed protocol semantics")
		}
	})
}

func TestOAuth2JITMailboxRequiresExactMappedVerifiedEndpointEvidence(t *testing.T) {
	profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 254})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 254, Canonicalization: profile})
	if err != nil {
		t.Fatal(err)
	}
	mapping := sso.AttributeMappingSpec{Version: 7, SubjectClaim: "stable_id", EmailClaim: "work_mail", VerifiedEmailClaim: "work_mail_verified"}
	for _, tc := range []struct {
		name, mail                     string
		verified, authoritative, claim bool
		mappingVersion                 uint64
		source                         sso.AttributeSource
		allowed                        bool
	}{
		{name: "native exact routed domain", mail: "New@ENTERPRISE.example", verified: true, authoritative: true, claim: true, mappingVersion: 7, source: sso.AttributeSourceOAuthIdentityEndpoint, allowed: true},
		{name: "foreign domain", mail: "new@elsewhere.example", verified: true, authoritative: true, claim: true, mappingVersion: 7, source: sso.AttributeSourceOAuthIdentityEndpoint},
		{name: "subdomain", mail: "new@branch.enterprise.example", verified: true, authoritative: true, claim: true, mappingVersion: 7, source: sso.AttributeSourceOAuthIdentityEndpoint},
		{name: "unverified attribute", mail: "new@enterprise.example", claim: true, mappingVersion: 7, source: sso.AttributeSourceOAuthIdentityEndpoint},
		{name: "not authoritative", mail: "new@enterprise.example", verified: true, claim: true, mappingVersion: 7, source: sso.AttributeSourceOAuthIdentityEndpoint},
		{name: "verification false", mail: "new@enterprise.example", verified: true, authoritative: true, mappingVersion: 7, source: sso.AttributeSourceOAuthIdentityEndpoint},
		{name: "stale mapping", mail: "new@enterprise.example", verified: true, authoritative: true, claim: true, mappingVersion: 6, source: sso.AttributeSourceOAuthIdentityEndpoint},
		{name: "OIDC is not OAuth2", mail: "new@enterprise.example", verified: true, authoritative: true, claim: true, mappingVersion: 7, source: sso.AttributeSourceOIDCIDToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attributes := make([]sso.VerifiedAttribute, 0, 2)
			for _, spec := range []sso.VerifiedAttributeSpec{
				{Name: "work_mail", Presence: sso.AttributeValue, StringValue: &tc.mail, Verified: tc.verified, Authoritative: tc.authoritative, Provenance: sso.AttributeProvenance{ProviderID: "provider", ProviderProfileVersion: 3, Issuer: "https://issuer.example", Source: tc.source}},
				{Name: "work_mail_verified", Presence: sso.AttributeValue, BooleanValue: &tc.claim, Provenance: sso.AttributeProvenance{ProviderID: "provider", ProviderProfileVersion: 3, Issuer: "https://issuer.example", Source: tc.source}},
			} {
				a, err := sso.NewVerifiedAttribute(spec)
				if err != nil {
					t.Fatal("synthetic typed attribute", err)
				}
				attributes = append(attributes, a)
			}
			assertion, err := sso.NewProtocolAssertion(sso.ProtocolAssertion{ProviderID: "provider", OrganizationID: "org", ProviderSubject: "stable-subject", ProviderProfileVersion: 3, MappingVersion: tc.mappingVersion, Attributes: attributes})
			if err != nil {
				t.Fatal("synthetic native projection", err)
			}
			got, err := selectOAuth2JITAssertionMailbox(parser, mapping, 7, "enterprise.example", assertion)
			if tc.allowed {
				if err != nil || got.Canonical().Record().Value != "new@enterprise.example" {
					t.Fatal("native verified mailbox rejected", err)
				}
			} else if !errors.Is(err, sso.ErrForbidden) || got != (email.Address{}) {
				t.Fatal("unapproved OAuth2 mailbox selected", err)
			}
		})
	}
}

func TestOAuth2JITSelectionCannotEnableAnUnownedService(t *testing.T) {
	for _, service := range []*ProviderOAuth2LoginCompletionService{nil, {}} {
		selected, err := service.WithJIT(ProviderOAuth2LoginJITConfig{})
		if !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
			t.Fatal("unowned OAuth2 service enabled JIT")
		}
	}
}
