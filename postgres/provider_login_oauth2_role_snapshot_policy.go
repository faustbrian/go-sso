package postgres

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// StaticOAuth2RoleSnapshotMapping selects fixed custom-role IDs from exact
// boolean endpoint observations under one complete installed proof/mapping.
// No claim chooses a role ID, organization or membership. This profile is for
// existing linked members only, not first-login provisioning.
type StaticOAuth2RoleSnapshotMapping struct {
	OrganizationID organization.ID
	ProviderID     sso.ProviderID
	Mapping        sso.AttributeMapping
	IdentityProof  sso.IdentityProofPolicy
	Rules          []StaticOAuth2RoleRule
}

// StaticOAuth2RoleRule grants only RoleID for true and withdraws only this
// provider's custom-role grant for false. Other scalar/presence kinds deny.
type StaticOAuth2RoleRule struct {
	ClaimName string
	RoleID    organization.ID
}

func (StaticOAuth2RoleSnapshotMapping) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.StaticOAuth2RoleSnapshotMapping(redacted)"))
}

func (StaticOAuth2RoleSnapshotMapping) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (StaticOAuth2RoleSnapshotMapping) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type providerOAuth2RoleSnapshotMapping struct {
	organizationID  organization.ID
	providerID      sso.ProviderID
	providerVersion uint64
	mapping         sso.AttributeMappingSpec
	proof           sso.IdentityProofPolicy
	proofSpec       sso.IdentityProofPolicySpec
	rules           []StaticOAuth2RoleRule
	claimNames      []string
	digest          [32]byte
}

func newProviderOAuth2RoleSnapshotMapping(c StaticOAuth2RoleSnapshotMapping, configured StaticOAuth2LoginProfile, transport StaticOAuth2CompletionProfile, clock oauth.Clock) (providerOAuth2RoleSnapshotMapping, error) {
	invalid := providerOAuth2RoleSnapshotMapping{}
	mapping, mapErr := c.Mapping.Spec()
	proof, proofErr := c.IdentityProof.SpecWithRoleSnapshot()
	if mapErr != nil || proofErr != nil || !proof.RoleSnapshot.Enabled() || clock == nil || len(c.Rules) < 1 || len(c.Rules) > 100 ||
		c.OrganizationID != configured.OrganizationID || c.ProviderID != configured.ProviderID ||
		transport.OrganizationID != c.OrganizationID || transport.ProviderID != c.ProviderID || mapping.Version != configured.MappingVersion ||
		transport.Profile.Profile.Version != configured.ProviderVersion || proof.Issuer != transport.Profile.Profile.Issuer || mapping.SubjectClaim != transport.Profile.Details.SubjectClaim {
		return invalid, sso.ErrInvalidInput
	}
	request := sso.ProviderRegisterOauthRequest{IdentityProofPolicy: c.IdentityProof, Mapping: c.Mapping, Domains: []string{configured.Domain}}
	var endpoints [3]*url.URL
	for i, raw := range []string{transport.Profile.Profile.AuthorizationEndpoint, transport.Profile.Profile.TokenEndpoint, transport.Profile.Details.UserInfoEndpoint} {
		var err error
		endpoints[i], err = url.Parse(raw)
		if err != nil {
			return invalid, sso.ErrInvalidInput
		}
	}
	request.AuthorizationEndpoint, request.TokenEndpoint, request.IdentityEndpoint = *endpoints[0], *endpoints[1], *endpoints[2]
	switch transport.Profile.Profile.ClientAuthentication {
	case oauth.ClientSecretPost:
		request.ClientAuthentication = sso.OAuthClientSecretPost
	case oauth.ClientSecretBasic:
		request.ClientAuthentication = sso.OAuthClientSecretBasic
	case oauth.PublicClient:
		return invalid, sso.ErrInvalidInput
	default:
		return invalid, sso.ErrInvalidInput
	}
	if request.ValidateConfigurationWithRoleSnapshot() != nil {
		return invalid, sso.ErrInvalidInput
	}
	selection, _ := proof.RoleSnapshot.Spec()
	if _, err := oauth.NewOAuth2RoleSnapshotPolicy(oauth.OAuth2RoleSnapshotPolicySpec{
		EndpointContractID: selection.EndpointContractID, SnapshotClaim: selection.SnapshotClaim, MaximumAge: selection.MaximumAge,
	}); err != nil {
		return invalid, sso.ErrInvalidInput
	}
	rules := slices.Clone(c.Rules)
	slices.SortFunc(rules, func(a, b StaticOAuth2RoleRule) int { return strings.Compare(a.ClaimName, b.ClaimName) })
	roles := make(map[organization.ID]bool, len(rules))
	claimNames := make([]string, len(rules))
	projected := providerOAuth2MappedClaimNames(mapping)
	for i, rule := range rules {
		if !providerLoginRoleClaimName(rule.ClaimName) || !providerLoginCustomRoleID(rule.RoleID) || roles[rule.RoleID] ||
			i > 0 && rules[i-1].ClaimName == rule.ClaimName || rule.ClaimName == mapping.SubjectClaim || rule.ClaimName == selection.SnapshotClaim || slices.Contains(projected, rule.ClaimName) {
			return invalid, sso.ErrInvalidInput
		}
		roles[rule.RoleID], claimNames[i] = true, rule.ClaimName
	}
	// The existing wire owner enforces the exact scalar-name/secret exclusions
	// without opening custody or doing I/O during trusted policy construction.
	validator, err := newProviderOAuth2Transport(transport, clock, []byte("configuration-validation"), append(projected, claimNames...))
	if err != nil {
		return invalid, sso.ErrInvalidInput
	}
	validator.Close()
	wireProof, err := providerOAuthProofToWire(proof)
	if err != nil {
		return invalid, sso.ErrInvalidInput
	}
	encoded, err := providerLoginPayloadEncode(struct {
		Domain         string
		OrganizationID organization.ID
		ProviderID     sso.ProviderID
		Mapping        sso.AttributeMappingSpec
		Proof          providerOAuthProofWire
		Rules          []StaticOAuth2RoleRule
	}{"golib.sso.oauth2.role-snapshot-mapping.v1", c.OrganizationID, c.ProviderID, mapping, wireProof, rules})
	defer clear(encoded)
	if err != nil {
		return invalid, sso.ErrInvalidInput
	}
	return providerOAuth2RoleSnapshotMapping{organizationID: c.OrganizationID, providerID: c.ProviderID, providerVersion: configured.ProviderVersion,
		mapping: mapping, proof: c.IdentityProof, proofSpec: proof, rules: rules, claimNames: claimNames, digest: sha256.Sum256(encoded)}, nil
}

func (m providerOAuth2RoleSnapshotMapping) desiredRoles(assertion sso.ProtocolAssertion, now time.Time) ([]organization.ID, organization.OAuth2ProviderRoleSnapshot, error) {
	var absent organization.OAuth2ProviderRoleSnapshot
	if len(m.rules) == 0 || assertion.ProviderID != m.providerID || assertion.OrganizationID != m.organizationID ||
		assertion.ProviderProfileVersion != m.providerVersion || assertion.MappingVersion != m.mapping.Version || assertion.ValidateOAuthRoleSnapshotAt(m.proof, now) != nil {
		return nil, absent, sso.ErrForbidden
	}
	roles := make([]organization.ID, 0, len(m.rules))
	for _, rule := range m.rules {
		found := false
		for _, attribute := range assertion.Attributes {
			spec, err := attribute.Spec()
			if err != nil {
				return nil, absent, sso.ErrForbidden
			}
			if spec.Name != rule.ClaimName {
				continue
			}
			if spec.Presence != sso.AttributeValue || spec.BooleanValue == nil || !spec.Verified || !spec.Authoritative {
				return nil, absent, sso.ErrForbidden
			}
			if *spec.BooleanValue {
				roles = append(roles, rule.RoleID)
			}
			found = true
			break
		}
		if !found {
			return nil, absent, sso.ErrForbidden
		}
	}
	at, err := assertion.RoleSnapshot.SnapshotAt()
	if err != nil {
		return nil, absent, sso.ErrForbidden
	}
	selection, err := m.proofSpec.RoleSnapshot.Spec()
	if err != nil {
		return nil, absent, sso.ErrForbidden
	}
	snapshot, err := organization.NewOAuth2ProviderRoleSnapshot(organization.OAuth2ProviderRoleSnapshotSpec{
		EndpointContractID: organization.ID(selection.EndpointContractID), PolicyVersion: m.proofSpec.Version, SnapshotAt: at,
	})
	if err != nil {
		return nil, absent, sso.ErrForbidden
	}
	slices.Sort(roles)
	return roles, snapshot, nil
}
