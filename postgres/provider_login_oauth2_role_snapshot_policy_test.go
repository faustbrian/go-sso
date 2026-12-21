package postgres

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

type oauth2RolePolicyClock struct{ at time.Time }

func (c oauth2RolePolicyClock) Now() time.Time { return c.at }

func oauth2RolePolicyFixture(t *testing.T) (StaticOAuth2RoleSnapshotMapping, StaticOAuth2LoginProfile, StaticOAuth2CompletionProfile, time.Time) {
	t.Helper()
	stored := oauth2RoleSnapshotConfigurationFixture(t, true)
	proof, err := sso.NewIdentityProofPolicy(stored.Proof)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(stored.Mapping)
	if err != nil {
		t.Fatal(err)
	}
	configured := StaticOAuth2LoginProfile{OrganizationID: "organization", ProviderID: "provider", Domain: stored.Domains[0], ProviderVersion: 9,
		CredentialGeneration: 3, MappingVersion: stored.Mapping.Version, ClientID: "synthetic-client", ProtocolRedirectURI: "https://application.example/sso/oauth2/callback", Scopes: []string{"identity"}}
	transport := StaticOAuth2CompletionProfile{OrganizationID: configured.OrganizationID, ProviderID: configured.ProviderID,
		Profile: oauth.OAuth2UserInfoProfile{Profile: oauth.ProviderProfile{ID: "configured-profile", Version: configured.ProviderVersion,
			Issuer: stored.Proof.Issuer, AuthorizationEndpoint: stored.AuthorizationEndpoint, TokenEndpoint: stored.TokenEndpoint,
			RedirectURI: configured.ProtocolRedirectURI, ClientID: configured.ClientID, ClientAuthentication: oauth.ClientSecretPost,
			Scopes: configured.Scopes, ResponseMode: "query", PKCEMethod: "S256", StateBytes: 32, Timeout: 5 * time.Second, ClockSkew: time.Minute,
			MaxResponseBytes: 4096, MaxTokenBytes: 1024, MaxCodeBytes: 1024},
			Details: oauth.OAuth2UserInfoDetails{UserInfoEndpoint: stored.IdentityEndpoint, SubjectClaim: stored.Mapping.SubjectClaim,
				SubjectEncoding: oauth.OAuth2StringSubject, ProofLifetime: 10 * time.Second}}}
	selection := StaticOAuth2RoleSnapshotMapping{OrganizationID: configured.OrganizationID, ProviderID: configured.ProviderID,
		Mapping: mapping, IdentityProof: proof, Rules: []StaticOAuth2RoleRule{{ClaimName: "can_read", RoleID: "role-reader"}, {ClaimName: "can_export", RoleID: "role-exporter"}}}
	return selection, configured, transport, time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
}

func oauth2RolePolicyAssertion(t *testing.T, selection StaticOAuth2RoleSnapshotMapping, configured StaticOAuth2LoginProfile, now time.Time) sso.ProtocolAssertion {
	t.Helper()
	proof, err := selection.IdentityProof.SpecWithRoleSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	provenance := sso.AttributeProvenance{ProviderID: configured.ProviderID, ProviderProfileVersion: configured.ProviderVersion,
		Issuer: proof.Issuer, Source: sso.AttributeSourceOAuthIdentityEndpoint}
	evidence, err := sso.NewOAuthRoleSnapshotEvidence(sso.OAuthRoleSnapshotEvidenceSpec{Policy: selection.IdentityProof, Provenance: provenance,
		OrganizationID: configured.OrganizationID, ProviderSubject: "existing-linked-subject", MappingVersion: configured.MappingVersion,
		SnapshotUnixSeconds: strconv.FormatInt(now.Add(-time.Second).Unix(), 10), ObservedAt: now, ValidUntil: now.Add(5 * time.Second), ResourceValidUntil: now.Add(10 * time.Second), CallbackValidUntil: now.Add(8 * time.Second)})
	if err != nil {
		t.Fatal("construct ordinary synthetic mapping evidence", err)
	}
	assertion := sso.ProtocolAssertion{ProviderID: configured.ProviderID, OrganizationID: configured.OrganizationID, ProviderSubject: "existing-linked-subject",
		ProviderProfileVersion: configured.ProviderVersion, MappingVersion: configured.MappingVersion, RoleSnapshot: evidence}
	for i, rule := range selection.Rules {
		value := i == 0
		attribute, err := sso.NewVerifiedAttribute(sso.VerifiedAttributeSpec{Name: rule.ClaimName, Presence: sso.AttributeValue, BooleanValue: &value,
			Verified: true, Authoritative: true, Provenance: provenance})
		if err != nil {
			t.Fatal(err)
		}
		assertion.Attributes = append(assertion.Attributes, attribute)
	}
	return assertion
}

func TestOAuth2RoleSnapshotMappingBindsCompleteSelectedPolicy(t *testing.T) {
	selection, configured, transport, now := oauth2RolePolicyFixture(t)
	mapping, err := newProviderOAuth2RoleSnapshotMapping(selection, configured, transport, oauth2RolePolicyClock{now})
	if err != nil {
		t.Fatal("supported linked-member snapshot selection rejected", err)
	}
	assertion := oauth2RolePolicyAssertion(t, selection, configured, now)
	roles, snapshot, err := mapping.desiredRoles(assertion, now)
	metadata, valid := snapshot.Value()
	if err != nil || !reflect.DeepEqual(roles, []organization.ID{"role-reader"}) || !valid ||
		metadata.EndpointContractID != "selected-complete-role-response-v1" || metadata.PolicyVersion != 4 || metadata.SnapshotAt != now.Add(-time.Second) {
		t.Fatal("selected mapping lost original snapshot evidence or exact boolean role intent", err)
	}
	selection.Rules[0].RoleID = "changed-after-construction"
	roles, _, err = mapping.desiredRoles(assertion, now)
	if err != nil || !reflect.DeepEqual(roles, []organization.ID{"role-reader"}) {
		t.Fatal("caller mutation changed the retained role selection", err)
	}
	if _, _, err := mapping.desiredRoles(assertion, now.Add(5*time.Second)); err != sso.ErrForbidden {
		t.Fatal("exclusive original evidence cutoff was renewed", err)
	}
}

func TestOAuth2RoleSnapshotMappingRejectsUnselectedOrAmbiguousConfiguration(t *testing.T) {
	for name, change := range map[string]func(*StaticOAuth2RoleSnapshotMapping){
		"proof":                    func(c *StaticOAuth2RoleSnapshotMapping) { c.IdentityProof = sso.IdentityProofPolicy{} },
		"mapping":                  func(c *StaticOAuth2RoleSnapshotMapping) { c.Mapping = sso.AttributeMapping{} },
		"no roles":                 func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules = nil },
		"built-in membership role": func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules[0].RoleID = "owner" },
		"duplicate role":           func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules[1].RoleID = c.Rules[0].RoleID },
		"duplicate claim":          func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules[1].ClaimName = c.Rules[0].ClaimName },
		"identity claim":           func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules[0].ClaimName = "email" },
		"snapshot claim":           func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules[0].ClaimName = "role_snapshot_at" },
		"secret claim":             func(c *StaticOAuth2RoleSnapshotMapping) { c.Rules[0].ClaimName = "access_token" },
		"foreign organization":     func(c *StaticOAuth2RoleSnapshotMapping) { c.OrganizationID = "another-org" },
	} {
		t.Run(name, func(t *testing.T) {
			selection, configured, transport, now := oauth2RolePolicyFixture(t)
			change(&selection)
			if _, err := newProviderOAuth2RoleSnapshotMapping(selection, configured, transport, oauth2RolePolicyClock{now}); err != sso.ErrInvalidInput {
				t.Fatal("ambiguous selected role policy accepted", err)
			}
		})
	}
}

func TestOAuth2RoleSnapshotMappingKeepsRepresentableRefusalAtNativeOwner(t *testing.T) {
	for _, kind := range []string{"absent", "null", "string", "unverified", "not authoritative"} {
		t.Run(kind, func(t *testing.T) {
			selection, configured, transport, now := oauth2RolePolicyFixture(t)
			mapping, err := newProviderOAuth2RoleSnapshotMapping(selection, configured, transport, oauth2RolePolicyClock{now})
			if err != nil {
				t.Fatal(err)
			}
			assertion := oauth2RolePolicyAssertion(t, selection, configured, now)
			spec, err := assertion.Attributes[0].Spec()
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "absent":
				spec.Presence, spec.BooleanValue = sso.AttributeAbsent, nil
			case "null":
				spec.Presence, spec.BooleanValue = sso.AttributeNull, nil
			case "string":
				value := "true"
				spec.BooleanValue, spec.StringValue = nil, &value
			case "unverified":
				spec.Verified = false
			case "not authoritative":
				spec.Authoritative = false
			}
			assertion.Attributes[0], err = sso.NewVerifiedAttribute(spec)
			if err != nil {
				t.Fatal(err)
			}
			if roles, _, err := mapping.desiredRoles(assertion, now); err != sso.ErrForbidden || len(roles) != 0 {
				t.Fatal("unusable role observation became a grant/withdrawal or unsettled error", err)
			}
		})
	}
}
