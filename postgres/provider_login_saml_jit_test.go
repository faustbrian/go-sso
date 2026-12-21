package postgres

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestSAMLJITMailboxRequiresExactSignedMappedVerification(t *testing.T) {
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 254})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 254, Canonicalization: normalization})
	if err != nil {
		t.Fatal(err)
	}
	mapping := sso.AttributeMappingSpec{Version: 7, SubjectClaim: "name_id", EmailClaim: "work_mail", VerifiedEmailClaim: "work_mail_verified"}
	profile := StaticSAMLLoginProfile{OrganizationID: "org", ProviderID: "provider", MappingVersion: 7, ProviderVersion: 3, Domain: "enterprise.example"}
	const issuer = "https://idp.enterprise.example"
	for _, tc := range []struct {
		name, mail        string
		verified          bool
		presence          sso.AttributePresence
		source            sso.AttributeSource
		issuer            string
		mapping, provider uint64
		allowed           bool
	}{
		{name: "signed explicit true", mail: "New@ENTERPRISE.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 3, allowed: true},
		{name: "false", mail: "new@enterprise.example", presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 3},
		{name: "absent", presence: sso.AttributeAbsent, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 3},
		{name: "null", presence: sso.AttributeNull, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 3},
		{name: "foreign domain", mail: "new@other.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 3},
		{name: "subdomain", mail: "new@branch.enterprise.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 3},
		{name: "OIDC is not SAML", mail: "new@enterprise.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceOIDCIDToken, issuer: issuer, mapping: 7, provider: 3},
		{name: "foreign issuer", mail: "new@enterprise.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: "urn:other:idp", mapping: 7, provider: 3},
		{name: "stale mapping", mail: "new@enterprise.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 6, provider: 3},
		{name: "stale provider", mail: "new@enterprise.example", verified: true, presence: sso.AttributeValue, source: sso.AttributeSourceSAMLAssertion, issuer: issuer, mapping: 7, provider: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provenance := sso.AttributeProvenance{ProviderID: profile.ProviderID, ProviderProfileVersion: tc.provider, Issuer: tc.issuer, Source: tc.source}
			mail, claim := sso.VerifiedAttributeSpec{Name: mapping.EmailClaim, Presence: tc.presence, Provenance: provenance}, sso.VerifiedAttributeSpec{Name: mapping.VerifiedEmailClaim, Presence: tc.presence, Provenance: provenance}
			if tc.presence == sso.AttributeValue {
				mail.StringValue, claim.BooleanValue = &tc.mail, &tc.verified
			}
			// The leaf deliberately infers no Verified/Authoritative flags from
			// signing. This selected policy requires the separate signed true claim.
			var attributes []sso.VerifiedAttribute
			for _, spec := range []sso.VerifiedAttributeSpec{mail, claim} {
				attribute, err := sso.NewVerifiedAttribute(spec)
				if err != nil {
					t.Fatal(err)
				}
				attributes = append(attributes, attribute)
			}
			assertion, err := sso.NewProtocolAssertion(sso.ProtocolAssertion{OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID, ProviderProfileVersion: tc.provider, MappingVersion: tc.mapping, ProviderSubject: "opaque-subject", Attributes: attributes})
			if err != nil {
				t.Fatal(err)
			}
			got, err := selectSAMLJITMailbox(parser, mapping, profile, issuer, assertion)
			if tc.allowed {
				if err != nil || got.Canonical().Record().Value != "new@enterprise.example" {
					t.Fatal("exact signed verified routed mailbox denied", err)
				}
			} else if !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("ineligible signed mailbox selected", err)
			}
		})
	}
}

func TestSAMLJITOutputRetainsDistinctOptionalSchema(t *testing.T) {
	legacy, err := encodeSAMLCallbackOutput(samlCallbackOutput{Schema: 1}, nil)
	if err != nil || bytes.Contains(legacy, []byte(`"JIT"`)) {
		t.Fatal("unselected SAML serialization changed", err)
	}
	if saved, err := decodeSAMLCallbackOutput(legacy, nil); err != nil || saved.Schema != 1 || saved.JIT != nil {
		t.Fatal("unselected SAML schema changed", err)
	}
	selected, err := encodeSAMLCallbackOutput(samlCallbackOutput{Schema: 1, JIT: &providerLoginJITWire{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if saved, err := decodeSAMLCallbackOutput(selected, nil); err != nil || saved.Schema != 5 || saved.JIT == nil {
		t.Fatal("selected SAML JIT schema aliased ordinary or role output", err)
	}
	if _, err := encodeSAMLCallbackOutput(samlCallbackOutput{Schema: 1, JIT: &providerLoginJITWire{}, RoleUpdate: &providerLoginRoleUpdateWire{}}, nil); err == nil {
		t.Fatal("first-login JIT silently composed repeat-role mutation")
	}
}

func TestSAMLJITSelectionRequiresExistingOwnedService(t *testing.T) {
	for _, service := range []*ProviderSAMLLoginCompletionService{nil, {}} {
		if got, err := service.WithJIT(ProviderSAMLLoginJITConfig{}); !errors.Is(err, sso.ErrInvalidInput) || got != nil {
			t.Fatal("SAML JIT selected unowned service", err)
		}
	}
}

func TestSAMLJITRestoreRetainsOriginalIdentityAndOwnerDeadline(t *testing.T) {
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 254})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 254, Canonicalization: normalization, PreserveDisplay: true})
	if err != nil {
		t.Fatal(err)
	}
	mail, err := parser.Parse("original@enterprise.example")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	owner := organization.CredentialAuthorityObservation{TenantID: "tenant", OrganizationID: "org", Version: 3, CredentialVersion: 1,
		ReadStartedAt: now, VerifiedAt: now, ValidUntil: now.Add(20 * time.Second)}
	policy := &providerSAMLJITPolicy{StaticSAMLJITPolicy: StaticSAMLJITPolicy{OrganizationID: "org", ProviderID: "provider", Version: 1, MappingVersion: 7, MembershipVersion: 1, MaximumMembers: 100, MaximumPerUser: 100},
		digest: [32]byte{1}, normalizationProfile: "email-v1", normalizationVersion: 1, comparisonProfile: "canonical-email-v1"}
	phase := &providerLoginCallbackPhase{saml: &samlLoginCallbackPhase{admitted: samlCallbackAdmission{jitPolicy: policy, jit: &samlJITCandidate{mail: mail}, evidence: SAMLVerifiedResponse{ProviderSubject: "original-subject"}}}}
	phase.authority.organization = owner
	phase.original.Proof.OrganizationID, phase.original.Proof.Domain = "org", "enterprise.example"
	phase.original.ProviderID, phase.original.Issuer = "provider", "urn:example:saml:idp"
	phase.found.Row.MappingVersion = 7
	provider, err := SSOSAMLAccountProviderNamespace("org", "provider")
	if err != nil {
		t.Fatal(err)
	}
	account := kernel.ProviderAccountAdmission{Account: identity.Account{ID: "original-account", TenantID: "tenant", UserID: "original-user", Provider: provider, Issuer: phase.original.Issuer, Subject: "original-subject", Version: 1}, SocialLinkVersion: 1,
		Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: "original-credential", TenantID: "tenant", UserID: "original-user", Kind: identity.CredentialProvider, Owner: "sso", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}}
	wire := &providerLoginJITWire{Owner: owner, PolicyDigest: policy.digest, Email: identity.Identifier{ID: "original-identifier", UserID: "original-user", Kind: identity.IdentifierEmail, CanonicalValue: mail.Canonical().Record().Value, DisplayValue: mail.Display(), Verified: true, Version: 1, NormalizationProfile: "email-v1", NormalizationVersion: 1}}
	until := now.Add(10 * time.Second)
	first, fields, err := phase.restoreSAMLJIT(wire, account, until)
	if err != nil || len(fields) != 2 || !reflect.DeepEqual(first.intent.Account, account) || first.intent.Email != wire.Email || first.owner != owner || first.intent.ValidUntil != until || first.membership.ExpectedOrganizationVersion() != 4 {
		t.Fatal("original encrypted SAML identity or owner observation changed", err)
	}
	phase.authority.organization.ReadStartedAt = now.Add(3 * time.Second)
	phase.authority.organization.VerifiedAt = now.Add(3 * time.Second)
	phase.authority.organization.ValidUntil = now.Add(23 * time.Second)
	restored, restoredFields, err := phase.restoreSAMLJIT(wire, account, until)
	if err != nil || !reflect.DeepEqual(restored.intent, first.intent) || restored.owner != owner || !reflect.DeepEqual(restoredFields, fields) {
		t.Fatal("fresh read replaced original prospective IDs or renewed owner freshness", err)
	}
	if _, _, err := phase.restoreSAMLJIT(wire, account, owner.ValidUntil.Add(time.Second)); err == nil {
		t.Fatal("original encrypted owner deadline was renewed")
	}
	changed := account
	changed.Account.UserID = "replacement-user"
	if _, _, err := phase.restoreSAMLJIT(wire, changed, until); err == nil {
		t.Fatal("recovery substituted another prospective identity")
	}
}
