package postgres

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// StaticSAMLJITPolicy explicitly selects ordinary first-login membership for
// one installed SP-initiated provider/mapping. Capacities must match the current
// organization admission policy. Every changed setting requires a new version;
// this metadata grants no provider, mailbox or provisioning authority.
type StaticSAMLJITPolicy struct {
	OrganizationID                             organization.ID
	ProviderID                                 sso.ProviderID
	Version, MappingVersion, MembershipVersion uint64
	MaximumMembers, MaximumPerUser             uint64
}

// ProviderSAMLLoginJITConfig selects the existing SAML creator and tenant email
// normalization/comparison/retirement policy. ClockSkew bounds the existing
// local wire parser; it never extends original browser, provider or Work grants.
// Profiles select no IdP-confirmation provisioning, email linking or role sync.
type ProviderSAMLLoginJITConfig struct {
	Address   email.AddressParser
	Directory kernel.SSOSAMLJITDomainConfig
	Profiles  []StaticSAMLJITPolicy
	ClockSkew time.Duration
}

func (ProviderSAMLLoginJITConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ProviderSAMLLoginJITConfig(redacted)"))
}
func (ProviderSAMLLoginJITConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderSAMLLoginJITConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderSAMLLoginJITConfig) LogValue() slog.Value {
	return slog.StringValue("postgres.ProviderSAMLLoginJITConfig(redacted)")
}

type providerSAMLJITPolicy struct {
	StaticSAMLJITPolicy
	address                                 email.AddressParser
	directory                               *kernel.SSOSAMLJITDomain
	comparisonProfile, normalizationProfile string
	normalizationVersion                    uint32
	clockSkew                               time.Duration
	digest                                  [32]byte
}

// WithJIT returns a selected copy, leaving the original and unselected providers
// linked-only. Selected SP callbacks use the installed SAML mapping and local
// signed-assertion parser, not request-supplied identity observations. Only an
// explicit signed true verification claim on the approved routed domain admits
// first login. Existing subjects retain ordinary linked-member processing.
//
// Construction performs no I/O or activation. Install the public Kernel subject,
// MFA provenance and organization histories before selection. Errors abort the
// original coordinator Work. This selection cannot combine with repeat-role sync
// or enable IdP-initiated JIT; original browser/one-use/replay/session fences stay
// mandatory. Copies share immutable policy and remain safe for concurrent calls.
func (s *ProviderSAMLLoginCompletionService) WithJIT(c ProviderSAMLLoginJITConfig) (*ProviderSAMLLoginCompletionService, error) {
	if s == nil || s.start == nil || s.start.saml == nil || s.start.directory == nil || s.effect == nil || s.roleSync != nil ||
		len(c.Profiles) == 0 || len(c.Profiles) > len(s.start.saml.profiles) || c.ClockSkew < 0 || c.ClockSkew > 5*time.Minute {
		return nil, sso.ErrInvalidInput
	}
	directory, err := kernel.NewSSOSAMLJITDomain(s.start.directory, c.Directory)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	example, err := c.Address.Parse("identity-jit-policy@example.invalid")
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	normalization := example.Canonical().Record()
	selected := *s
	selected.jitPolicies = make(map[sso.ProviderID]providerSAMLJITPolicy, len(c.Profiles))
	for _, policy := range c.Profiles {
		installed, ok := s.start.saml.profiles[policy.ProviderID]
		_, duplicate := selected.jitPolicies[policy.ProviderID]
		if !ok || duplicate || policy.OrganizationID != installed.OrganizationID || policy.MappingVersion != installed.MappingVersion ||
			policy.Version == 0 || policy.MembershipVersion == 0 || policy.MaximumMembers < 1 || policy.MaximumMembers > 100000 ||
			policy.MaximumPerUser < 1 || policy.MaximumPerUser > 1000 {
			return nil, sso.ErrInvalidInput
		}
		wire, err := providerLoginPayloadEncode(struct {
			Domain, Comparison, Normalization string
			NormalizationVersion              uint32
			ClockSkew                         time.Duration
			Policy                            StaticSAMLJITPolicy
		}{"golib.sso.saml.jit-policy.v1", c.Directory.ComparisonProfile, string(normalization.ProfileID), normalization.ProfileVersion, c.ClockSkew, policy})
		if err != nil {
			return nil, sso.ErrInvalidInput
		}
		selected.jitPolicies[policy.ProviderID] = providerSAMLJITPolicy{
			StaticSAMLJITPolicy: policy, address: c.Address, directory: directory,
			comparisonProfile: c.Directory.ComparisonProfile, normalizationProfile: string(normalization.ProfileID),
			normalizationVersion: normalization.ProfileVersion, clockSkew: c.ClockSkew, digest: sha256.Sum256(wire),
		}
		clear(wire)
	}
	return &selected, nil
}

func selectSAMLJITMailbox(parser email.AddressParser, mapping sso.AttributeMappingSpec, profile StaticSAMLLoginProfile, issuer string, assertion sso.ProtocolAssertion) (email.Address, error) {
	if assertion.Validate() != nil || issuer == "" || mapping.SubjectClaim != "name_id" || mapping.Version != profile.MappingVersion ||
		!providerLoginSAMLRoleClaimName(mapping.EmailClaim) || !providerLoginSAMLRoleClaimName(mapping.VerifiedEmailClaim) || mapping.EmailClaim == mapping.VerifiedEmailClaim ||
		assertion.OrganizationID != profile.OrganizationID || assertion.ProviderID != profile.ProviderID ||
		assertion.ProviderProfileVersion != profile.ProviderVersion || assertion.MappingVersion != profile.MappingVersion {
		return email.Address{}, sso.ErrForbidden
	}
	var mailbox string
	var emailSeen, verifiedSeen bool
	for _, attribute := range assertion.Attributes {
		spec, err := attribute.Spec()
		if err != nil || spec.Provenance.Source != sso.AttributeSourceSAMLAssertion || spec.Provenance.Issuer != issuer {
			return email.Address{}, sso.ErrForbidden
		}
		switch spec.Name {
		case mapping.EmailClaim:
			if emailSeen || spec.Presence != sso.AttributeValue || spec.StringValue == nil || spec.BooleanValue != nil {
				return email.Address{}, sso.ErrForbidden
			}
			mailbox, emailSeen = *spec.StringValue, true
		case mapping.VerifiedEmailClaim:
			if verifiedSeen || spec.Presence != sso.AttributeValue || spec.BooleanValue == nil || !*spec.BooleanValue || spec.StringValue != nil {
				return email.Address{}, sso.ErrForbidden
			}
			verifiedSeen = true
		}
	}
	if !emailSeen || !verifiedSeen {
		return email.Address{}, sso.ErrForbidden
	}
	mail, err := parser.Parse(email.AddressInput(mailbox))
	if err != nil {
		return email.Address{}, sso.ErrForbidden
	}
	_, domain, ok := strings.Cut(mail.Canonical().Record().Value, "@")
	if !ok || domain != profile.Domain {
		return email.Address{}, sso.ErrForbidden
	}
	return mail, nil
}
