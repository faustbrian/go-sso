package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func (p *providerLoginCallbackPhase) oauth2NativeRecipient(ctx context.Context, result providerLoginCallbackExchange) (providerLoginCallbackRecipient, *providerLoginJITWire, error) {
	recipient, err := p.service.resolveProviderLoginCallbackRecipient(ctx, p.original, result.Identity, p.policy.PolicyNamespace)
	if !errors.Is(err, errProviderLoginRecipientLinkUnavailable) {
		return recipient, nil, err
	}
	policy := p.oauthJITPolicy
	if policy == nil || !result.providerEnabled || !policy.selectsMapping(result.mapping, result.oauth2Proof, *p.oauth2) {
		return providerLoginCallbackRecipient{}, nil, errProviderLoginRecipientIneligible
	}
	mail, err := selectOAuth2JITObservedMailbox(policy.address, result.mapping, policy.MappingVersion, p.original.Proof.Domain, result.ObservedOAuth2Claims())
	if err != nil {
		return providerLoginCallbackRecipient{}, nil, errProviderLoginRecipientIneligible
	}
	return p.prepareOAuth2JITRecipient(ctx, result.Identity.Subject(), mail)
}

func (p *providerLoginCallbackPhase) oauth2AdapterRecipient(ctx context.Context, evidence OAuth2ProtocolEvidence, config OAuth2ProtocolAdapterConfig) (providerLoginCallbackRecipient, *providerLoginJITWire, error) {
	recipient, err := p.service.readLinkedProviderRecipient(ctx, p.original, evidence.Assertion.ProviderSubject, evidence.ExpiresAt, p.policy.PolicyNamespace)
	if !errors.Is(err, errProviderLoginRecipientLinkUnavailable) {
		return recipient, nil, err
	}
	policy := p.oauthJITPolicy
	mapping, mapErr := config.Mapping.Spec()
	proof, proofErr := config.IdentityProof.Spec()
	if policy == nil || mapErr != nil || proofErr != nil || !policy.selectsMapping(mapping, proof, *p.oauth2) {
		return providerLoginCallbackRecipient{}, nil, errProviderLoginRecipientIneligible
	}
	mail, err := selectOAuth2JITAssertionMailbox(policy.address, mapping, policy.MappingVersion, p.original.Proof.Domain, evidence.Assertion)
	if err != nil {
		return providerLoginCallbackRecipient{}, nil, errProviderLoginRecipientIneligible
	}
	return p.prepareOAuth2JITRecipient(ctx, evidence.Assertion.ProviderSubject, mail)
}

func (p *providerLoginCallbackPhase) prepareOAuth2JITRecipient(ctx context.Context, subject string, mail email.Address) (providerLoginCallbackRecipient, *providerLoginJITWire, error) {
	provider, err := SSOOAuth2AccountProviderNamespace(p.original.Proof.OrganizationID, p.original.ProviderID)
	if err != nil {
		return providerLoginCallbackRecipient{}, nil, err
	}
	row := p.found.Row
	query := kernel.ProviderSigninAccountQuery{TenantID: row.TenantID, Provider: provider, Issuer: p.original.Issuer, Subject: subject}
	available, err := p.service.directory.SSOOAuth2SubjectAvailable(ctx, query)
	if err != nil {
		return providerLoginCallbackRecipient{}, nil, providerError(ctx, err)
	}
	if !available {
		return providerLoginCallbackRecipient{}, nil, errProviderLoginRecipientIneligible
	}
	var ids [4]identity.SubjectID
	for i := range ids {
		ids[i], err = identity.NewSubjectID()
		if err != nil {
			return providerLoginCallbackRecipient{}, nil, err
		}
	}
	user := identity.UserID(ids[0])
	account := kernel.ProviderAccountAdmission{
		Account: identity.Account{TenantID: row.TenantID, UserID: user, ID: identity.AccountID(ids[1]),
			Provider: provider, Issuer: query.Issuer, Subject: query.Subject, Version: 1},
		SocialLinkVersion: 1,
		Credential: kernel.CredentialAdmission{
			Credential: identity.CredentialRef{TenantID: row.TenantID, UserID: user,
				ID: identity.CredentialID(ids[2]), Kind: identity.CredentialProvider, Owner: "sso", Version: 1},
			UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1,
		},
	}
	canonical := mail.Canonical().Record()
	wire := &providerLoginJITWire{Owner: p.authority.organization, PolicyDigest: p.oauthJITPolicy.digest,
		Email: identity.Identifier{ID: identity.IdentifierID(ids[3]), UserID: user, Kind: identity.IdentifierEmail,
			CanonicalValue: canonical.Value, DisplayValue: mail.Display(), Verified: true, Version: 1,
			NormalizationProfile: string(canonical.ProfileID), NormalizationVersion: canonical.ProfileVersion}}
	return providerLoginCallbackRecipient{account: account, member: wire.Owner, factorVersion: 1, policyVersion: 1}, wire, nil
}

func (p *providerLoginCallbackPhase) restoreOAuth2JIT(wire *providerLoginJITWire, account kernel.ProviderAccountAdmission, until time.Time) (*providerLoginJITExecution, []identity.FeatureField, error) {
	policy := p.oauthJITPolicy
	if policy == nil || policy.MappingVersion != p.found.Row.MappingVersion || wire.PolicyDigest != policy.digest {
		return nil, nil, identity.ForbiddenError{}
	}
	current, original := p.authority.organization, wire.Owner
	query := organization.CredentialAuthorityQuery{TenantID: current.TenantID, OrganizationID: current.OrganizationID}
	if original.Validate(query, original.VerifiedAt) != nil || original.Version != current.Version || original.CredentialVersion != current.CredentialVersion ||
		until.After(original.ValidUntil) || wire.Email.NormalizationProfile != policy.normalizationProfile || wire.Email.NormalizationVersion != policy.normalizationVersion {
		return nil, nil, identity.ForbiddenError{}
	}
	provider, err := SSOOAuth2AccountProviderNamespace(p.original.Proof.OrganizationID, p.original.ProviderID)
	_, domain, mail := strings.Cut(wire.Email.CanonicalValue, "@")
	if err != nil || account.Account.Provider != provider || account.Account.Issuer != p.original.Issuer ||
		account.Account.TenantID != current.TenantID || !mail || domain != p.original.Proof.Domain {
		return nil, nil, identity.ForbiddenError{}
	}
	intent := kernel.SSOOAuth2JITIntent{Account: account, Email: wire.Email, ComparisonProfile: policy.comparisonProfile,
		JITPolicyVersion: policy.Version, MembershipPolicyVersion: policy.MembershipVersion, ValidUntil: until}
	identityField, err := kernel.SSOOAuth2JITIntentField(intent)
	if err != nil {
		return nil, nil, err
	}
	membership, err := organizationpg.NewProviderJITMembership(organizationpg.ProviderJITMembershipInput{
		Owner: original, UserID: account.Account.UserID, MaximumMembers: policy.MaximumMembers, MaximumPerUser: policy.MaximumPerUser})
	if err != nil {
		return nil, nil, err
	}
	field, err := membership.Field()
	if err != nil {
		return nil, nil, err
	}
	return &providerLoginJITExecution{oauth2Intent: &intent, owner: original, membership: membership}, []identity.FeatureField{identityField, field}, nil
}

func (p *providerLoginCallbackPhase) applyOAuth2JIT(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.oauthJITPolicy == nil || p.execution.jit.oauth2Intent == nil {
		return identity.ForbiddenError{}
	}
	user, err := p.oauthJITPolicy.directory.Apply(ctx, w, p, command, *p.execution.jit.oauth2Intent)
	if err != nil {
		return err
	}
	if err := mfapg.InitializeSSOOAuth2JIT(ctx, w, p, command); err != nil {
		return err
	}
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(user.TenantID), SubjectID: authorization.SubjectID(user.ID), PolicyNamespace: p.policy.PolicyNamespace}
	_, err = authoritypg.InitializeAuthority(ctx, w, scope, p.service.config.Coordinator.MaximumDuration)
	return err
}

// UpdateSSOOAuth2Organization implements the existing native session effect's
// synchronous original-Work port. Exactly one selected existing organization
// owner applies ordinary JIT membership or existing-member snapshot roles.
func (p *providerLoginCallbackPhase) UpdateSSOOAuth2Organization(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, record session.Session) error {
	if p == nil || p.oauth2 == nil || p.execution == nil ||
		owner != p || command != p.execution.command || !equalProviderOAuth2JITSession(record, p.execution.record) {
		return identity.ForbiddenError{}
	}
	if p.execution.jit != nil && p.execution.jit.oauth2Intent != nil && p.oauthRoleMapping == nil {
		return p.service.router.organizations.ApplyOAuth2ProviderJITMembership(ctx, w, owner, command, p.execution.jit.membership)
	}
	if p.execution.jit == nil && p.oauthRoleMapping != nil {
		return p.service.router.organizations.ApplyOAuth2ProviderRoleSnapshotUpdate(ctx, w, owner, command, p.execution.oauthRoleUpdate)
	}
	return identity.ForbiddenError{}
}

func equalProviderOAuth2JITSession(a, b session.Session) bool {
	return equalProviderLoginSessionWithFields(a, b, sessionpg.SSOOAuth2SigninSessionFields)
}
