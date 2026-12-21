package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

type samlJITCandidate struct{ mail email.Address }

type samlLoginJITExecution struct {
	intent     kernel.SSOSAMLJITIntent
	owner      organization.CredentialAuthorityObservation
	membership organizationpg.ProviderJITMembership
}

func (p providerSAMLJITPolicy) verify(ctx context.Context, installed providerSAMLLoginProfile, input SAMLResponseVerificationInput) (SAMLVerifiedResponse, *samlStoredLogoutSubject, sso.ProtocolAssertion, error) {
	deny := func() (SAMLVerifiedResponse, *samlStoredLogoutSubject, sso.ProtocolAssertion, error) {
		return SAMLVerifiedResponse{}, nil, sso.ProtocolAssertion{}, sso.ErrForbidden
	}
	profile, err := saml.NewPOSTResponseProfile(saml.POSTResponseConfig{SPEntityID: input.SPEntityID, IdentityProviderEntityID: input.IdentityProviderEntityID,
		AssertionConsumerURL: input.AssertionConsumerURL, SigningCertificates: input.SigningCertificates, ClockSkew: p.clockSkew})
	if err != nil {
		return deny()
	}
	profile, err = profile.WithNameIDFormatPolicy(input.NameIDPolicy)
	if err != nil {
		return deny()
	}
	if input.RequiredAuthenticationContext != "" {
		profile, err = profile.WithAuthenticationContext(input.RequiredAuthenticationContext)
		if err != nil {
			return deny()
		}
	}
	mapping, err := sso.NewAttributeMapping(installed.mapping)
	if err != nil {
		return deny()
	}
	approved := installed.configured
	// This pure projection describes the original installed signing scope.
	// Current disposition remains with native admission and the final Work;
	// a disabled/draining provider may never provision a new identity.
	profile, err = profile.WithAssertionMapping(sso.Provider{ID: string(approved.ProviderID), OrganizationID: string(approved.OrganizationID), Protocol: "saml",
		Enabled: true, Version: approved.ProviderVersion, MappingVersion: approved.MappingVersion}, mapping)
	if err != nil {
		return deny()
	}
	verified, err := profile.Validate(ctx, saml.POSTResponseInput{SAMLResponse: input.SAMLResponse, RequestID: input.RequestID, IssuedAt: input.IssuedAt, ExpiresAt: input.ExpiresAt, Now: input.Now})
	if err != nil {
		return deny()
	}
	evidence, err := verified.Evidence()
	if err != nil {
		return deny()
	}
	assertion, err := verified.ProtocolAssertion()
	if err != nil || assertion.ProviderSubject != evidence.ProviderSubject {
		return deny()
	}
	logout, err := verified.LogoutSubject()
	if err != nil {
		return deny()
	}
	subject := samlStoredLogoutSubject(logout)
	return SAMLVerifiedResponse(evidence), &subject, assertion, nil
}

func (s *ProviderLoginService) selectSAMLJITCandidate(ctx context.Context, selected samlCallbackAdmission, installed providerSAMLLoginProfile, enabled bool, assertion sso.ProtocolAssertion) (*samlJITCandidate, error) {
	original, evidence, policy := selected.original, selected.evidence, selected.jitPolicy
	if policy == nil || !enabled || policy.MappingVersion != original.MappingVersion || installed.configured.OrganizationID != policy.OrganizationID ||
		installed.configured.ProviderID != policy.ProviderID || installed.configured.Domain != original.Proof.Domain || assertion.ProviderSubject != evidence.ProviderSubject {
		return nil, sso.ErrForbidden
	}
	mail, err := selectSAMLJITMailbox(policy.address, installed.mapping, installed.configured, original.Issuer, assertion)
	if err != nil {
		return nil, sso.ErrForbidden
	}
	provider, err := SSOSAMLAccountProviderNamespace(original.Proof.OrganizationID, original.ProviderID)
	if err != nil {
		return nil, err
	}
	available, err := s.directory.SSOSAMLSubjectAvailable(ctx, kernel.ProviderSigninAccountQuery{TenantID: original.Command.TenantID, Provider: provider, Issuer: original.Issuer, Subject: evidence.ProviderSubject})
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if !available {
		return nil, sso.ErrForbidden
	}
	// Admission retains observations only. Prospective random IDs belong to
	// encrypted generation, so original preparation recovery cannot replace them.
	return &samlJITCandidate{mail: mail}, nil
}

func (p *providerLoginCallbackPhase) prepareSAMLJITRecipient() (providerLoginCallbackRecipient, *providerLoginJITWire, error) {
	selected := p.saml.admitted
	if selected.jit == nil {
		return selected.recipient, nil, nil
	}
	if selected.jitPolicy == nil {
		return providerLoginCallbackRecipient{}, nil, identity.ForbiddenError{}
	}
	provider, err := SSOSAMLAccountProviderNamespace(p.original.Proof.OrganizationID, p.original.ProviderID)
	if err != nil {
		return providerLoginCallbackRecipient{}, nil, err
	}
	var ids [4]identity.SubjectID
	for i := range ids {
		ids[i], err = identity.NewSubjectID()
		if err != nil {
			return providerLoginCallbackRecipient{}, nil, err
		}
	}
	row, user := p.found.Row, identity.UserID(ids[0])
	account := kernel.ProviderAccountAdmission{Account: identity.Account{TenantID: row.TenantID, UserID: user, ID: identity.AccountID(ids[1]), Provider: provider,
		Issuer: p.original.Issuer, Subject: selected.evidence.ProviderSubject, Version: 1}, SocialLinkVersion: 1,
		Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{TenantID: row.TenantID, UserID: user, ID: identity.CredentialID(ids[2]), Kind: identity.CredentialProvider, Owner: "sso", Version: 1},
			UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}}
	canonical := selected.jit.mail.Canonical().Record()
	wire := &providerLoginJITWire{Owner: p.authority.organization, PolicyDigest: selected.jitPolicy.digest,
		Email: identity.Identifier{ID: identity.IdentifierID(ids[3]), UserID: user, Kind: identity.IdentifierEmail, CanonicalValue: canonical.Value, DisplayValue: selected.jit.mail.Display(),
			Verified: true, Version: 1, NormalizationProfile: string(canonical.ProfileID), NormalizationVersion: canonical.ProfileVersion}}
	return providerLoginCallbackRecipient{account: account, member: wire.Owner, factorVersion: 1, policyVersion: 1}, wire, nil
}

func (p *providerLoginCallbackPhase) restoreSAMLJIT(wire *providerLoginJITWire, account kernel.ProviderAccountAdmission, until time.Time) (*samlLoginJITExecution, []identity.FeatureField, error) {
	selected := p.saml.admitted
	if wire == nil {
		if selected.jit != nil {
			return nil, nil, identity.ForbiddenError{}
		}
		return nil, nil, nil
	}
	policy := selected.jitPolicy
	if selected.jit == nil || policy == nil || wire.PolicyDigest != policy.digest || policy.MappingVersion != p.found.Row.MappingVersion {
		return nil, nil, identity.ForbiddenError{}
	}
	current, original := p.authority.organization, wire.Owner
	query := organization.CredentialAuthorityQuery{TenantID: current.TenantID, OrganizationID: current.OrganizationID}
	if original.Validate(query, original.VerifiedAt) != nil || original.Version != current.Version || original.CredentialVersion != current.CredentialVersion ||
		until.After(original.ValidUntil) || wire.Email.NormalizationProfile != policy.normalizationProfile || wire.Email.NormalizationVersion != policy.normalizationVersion ||
		wire.Email.CanonicalValue != selected.jit.mail.Canonical().Record().Value || wire.Email.DisplayValue != selected.jit.mail.Display() {
		return nil, nil, identity.ForbiddenError{}
	}
	provider, err := SSOSAMLAccountProviderNamespace(p.original.Proof.OrganizationID, p.original.ProviderID)
	if err != nil || account.Account.Provider != provider || account.Account.Issuer != p.original.Issuer || account.Account.TenantID != current.TenantID || account.Account.Subject != selected.evidence.ProviderSubject {
		return nil, nil, identity.ForbiddenError{}
	}
	intent := kernel.SSOSAMLJITIntent{Account: account, Email: wire.Email, ComparisonProfile: policy.comparisonProfile, JITPolicyVersion: policy.Version, MembershipPolicyVersion: policy.MembershipVersion, ValidUntil: until}
	identityField, err := kernel.SSOSAMLJITIntentField(intent)
	if err != nil {
		return nil, nil, err
	}
	membership, err := organizationpg.NewProviderJITMembership(organizationpg.ProviderJITMembershipInput{Owner: original, UserID: account.Account.UserID, MaximumMembers: policy.MaximumMembers, MaximumPerUser: policy.MaximumPerUser})
	if err != nil {
		return nil, nil, err
	}
	memberField, err := membership.Field()
	if err != nil {
		return nil, nil, err
	}
	return &samlLoginJITExecution{intent: intent, owner: original, membership: membership}, []identity.FeatureField{identityField, memberField}, nil
}

func (p *providerLoginCallbackPhase) applySAMLJIT(ctx context.Context, work kernel.Work, command identity.Command) error {
	policy, jit := p.saml.admitted.jitPolicy, p.saml.jit
	if policy == nil || jit == nil {
		return identity.ForbiddenError{}
	}
	user, err := policy.directory.Apply(ctx, work, p, command, jit.intent)
	if err != nil {
		return err
	}
	if err := mfapg.InitializeSSOSAMLJIT(ctx, work, p, command); err != nil {
		return err
	}
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(user.TenantID), SubjectID: authorization.SubjectID(user.ID), PolicyNamespace: p.policy.PolicyNamespace}
	_, err = authoritypg.InitializeAuthority(ctx, work, scope, p.service.config.Coordinator.MaximumDuration)
	return err
}
