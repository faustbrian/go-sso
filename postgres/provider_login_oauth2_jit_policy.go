package postgres

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// StaticOAuth2JITPolicy selects ordinary first-login membership for one exact
// configured OAuth2 provider and mapping. Capacities must match the existing
// organization admission configuration; every changed setting needs a new
// policy version. This metadata grants no provider or provisioning authority.
type StaticOAuth2JITPolicy struct {
	OrganizationID                             organization.ID
	ProviderID                                 sso.ProviderID
	Version, MappingVersion, MembershipVersion uint64
	MaximumMembers, MaximumPerUser             uint64
}

// ProviderOAuth2LoginJITConfig selects first-login provisioning without role
// synchronization or email linking. Address and Directory must use the tenant's
// existing directory normalization/comparison and identifier-retirement policy.
type ProviderOAuth2LoginJITConfig struct {
	Address   email.AddressParser
	Directory kernel.SSOOAuth2JITDomainConfig
	Profiles  []StaticOAuth2JITPolicy
}

func (ProviderOAuth2LoginJITConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ProviderOAuth2LoginJITConfig(redacted)"))
}
func (ProviderOAuth2LoginJITConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderOAuth2LoginJITConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type providerOAuth2JITPolicy struct {
	StaticOAuth2JITPolicy
	address                                 email.AddressParser
	directory                               *kernel.SSOOAuth2JITDomain
	comparisonProfile, normalizationProfile string
	normalizationVersion                    uint32
	digest                                  [32]byte
}

// WithJIT returns a selected copy, leaving this service linked-only or retaining
// its previous selection unchanged. Construction performs no I/O, adapter call,
// endpoint request or credential operation. Install native identity, subject,
// MFA and ordinary membership history before activating selected providers.
// Both built-in transport and explicitly selected adapter retain original
// OAuth2 proof/callback/token custody; OIDC and SAML profiles are not selected.
func (s *ProviderOAuth2LoginCompletionService) WithJIT(c ProviderOAuth2LoginJITConfig) (*ProviderOAuth2LoginCompletionService, error) {
	if s == nil || s.start == nil || s.start.directory == nil || s.effect == nil || len(c.Profiles) == 0 || len(c.Profiles) > len(s.profiles) {
		return nil, sso.ErrInvalidInput
	}
	directory, err := kernel.NewSSOOAuth2JITDomain(s.start.directory, c.Directory)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	example, err := c.Address.Parse("identity-jit-policy@example.invalid")
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	normalization := example.Canonical().Record()
	selected := *s
	selected.jitPolicies = make(map[providerLoginProfileKey]providerOAuth2JITPolicy, len(c.Profiles))
	for _, policy := range c.Profiles {
		key := providerLoginProfileKey{organization: policy.OrganizationID, provider: policy.ProviderID}
		_, transport := s.profiles[key]
		original, started := s.start.oauthProfiles[key]
		_, duplicate := selected.jitPolicies[key]
		_, roleSnapshot := s.roleSnapshots[key]
		if !transport || !started || duplicate || roleSnapshot || policy.MappingVersion != original.MappingVersion ||
			policy.Version == 0 || policy.MembershipVersion == 0 ||
			policy.MaximumMembers < 1 || policy.MaximumMembers > 100000 || policy.MaximumPerUser < 1 || policy.MaximumPerUser > 1000 {
			return nil, sso.ErrInvalidInput
		}
		wire, err := providerLoginPayloadEncode(struct {
			Domain, Comparison, Normalization string
			NormalizationVersion              uint32
			Policy                            StaticOAuth2JITPolicy
		}{"golib.sso.oauth2.jit-policy.v1", c.Directory.ComparisonProfile, string(normalization.ProfileID), normalization.ProfileVersion, policy})
		if err != nil {
			return nil, sso.ErrInvalidInput
		}
		selected.jitPolicies[key] = providerOAuth2JITPolicy{
			StaticOAuth2JITPolicy: policy, address: c.Address, directory: directory,
			comparisonProfile: c.Directory.ComparisonProfile, normalizationProfile: string(normalization.ProfileID),
			normalizationVersion: normalization.ProfileVersion, digest: sha256.Sum256(wire),
		}
		clear(wire)
	}
	return &selected, nil
}

func (p providerOAuth2JITPolicy) selectsMapping(mapping sso.AttributeMappingSpec, proof sso.IdentityProofPolicySpec, transport StaticOAuth2CompletionProfile) bool {
	return mapping.Version == p.MappingVersion && mapping.SubjectClaim == transport.Profile.Details.SubjectClaim &&
		providerLoginRoleClaimName(mapping.EmailClaim) && providerLoginRoleClaimName(mapping.VerifiedEmailClaim) && mapping.EmailClaim != mapping.VerifiedEmailClaim &&
		proof.EmailVerification == sso.OAuthEmailBooleanClaim
}

func selectOAuth2JITAssertionMailbox(parser email.AddressParser, mapping sso.AttributeMappingSpec, version uint64, domain string, a sso.ProtocolAssertion) (email.Address, error) {
	if a.Validate() != nil || a.MappingVersion != version || mapping.Version != version ||
		mapping.EmailClaim == "" || mapping.VerifiedEmailClaim == "" || mapping.EmailClaim == mapping.VerifiedEmailClaim {
		return email.Address{}, sso.ErrForbidden
	}
	var mailbox string
	var emailSeen, verifiedSeen bool
	for _, attribute := range a.Attributes {
		spec, err := attribute.Spec()
		if err != nil || spec.Provenance.Source != sso.AttributeSourceOAuthIdentityEndpoint {
			return email.Address{}, sso.ErrForbidden
		}
		switch spec.Name {
		case mapping.EmailClaim:
			if emailSeen || spec.Presence != sso.AttributeValue || spec.StringValue == nil || !spec.Verified || !spec.Authoritative {
				return email.Address{}, sso.ErrForbidden
			}
			mailbox, emailSeen = *spec.StringValue, true
		case mapping.VerifiedEmailClaim:
			if verifiedSeen || spec.Presence != sso.AttributeValue || spec.BooleanValue == nil || !*spec.BooleanValue {
				return email.Address{}, sso.ErrForbidden
			}
			verifiedSeen = true
		}
	}
	return parseOAuth2JITMailbox(parser, domain, mailbox, emailSeen && verifiedSeen)
}

func selectOAuth2JITObservedMailbox(parser email.AddressParser, mapping sso.AttributeMappingSpec, version uint64, domain string, claims []oauth.ObservedOAuth2Claim) (email.Address, error) {
	if mapping.Version == 0 || mapping.Version != version || mapping.EmailClaim == "" ||
		mapping.VerifiedEmailClaim == "" || mapping.EmailClaim == mapping.VerifiedEmailClaim ||
		len(claims) != len(providerOAuth2MappedClaimNames(mapping)) {
		return email.Address{}, sso.ErrForbidden
	}
	var mailbox string
	var emailSeen, verifiedSeen bool
	for _, claim := range claims {
		switch claim.Name() {
		case mapping.EmailClaim:
			value, ok := claim.StringValue()
			if emailSeen || !ok {
				return email.Address{}, sso.ErrForbidden
			}
			mailbox, emailSeen = value, true
		case mapping.VerifiedEmailClaim:
			verified, ok := claim.BoolValue()
			if verifiedSeen || !ok || !verified {
				return email.Address{}, sso.ErrForbidden
			}
			verifiedSeen = true
		}
	}
	return parseOAuth2JITMailbox(parser, domain, mailbox, emailSeen && verifiedSeen)
}

func parseOAuth2JITMailbox(parser email.AddressParser, domain, mailbox string, verified bool) (email.Address, error) {
	if !verified || mailbox == "" {
		return email.Address{}, sso.ErrForbidden
	}
	mail, err := parser.Parse(email.AddressInput(mailbox))
	if err != nil {
		return email.Address{}, sso.ErrForbidden
	}
	_, mailDomain, ok := strings.Cut(mail.Canonical().Record().Value, "@")
	if !ok || mailDomain != domain {
		return email.Address{}, sso.ErrForbidden
	}
	return mail, nil
}
