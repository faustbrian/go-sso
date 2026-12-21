package postgres

import (
	"context"
	"errors"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
)

// Only the existing encrypted callback preparation owns this detached wire.
// The issuer-only grant type and Root proof never undergo implicit JSON here.
type providerLoginOAuth2RoleSnapshotWire struct {
	Scope                       organization.ProviderRoleGrantScope
	MemberVersion               uint64
	MappingVersion              uint64
	OriginalFlowStartedAt       time.Time
	RoleIDs                     []organization.ID
	Evidence                    providerLoginOAuth2RoleEvidenceWire
	Member                      organization.CredentialAuthorityObservation
	Generation                  uint64
	ExpectedOrganizationVersion uint64
}

type providerLoginOAuth2RoleEvidenceWire struct {
	SnapshotUnixSeconds string
	ObservedAt          time.Time
	ValidUntil          time.Time
	ResourceValidUntil  time.Time
	CallbackValidUntil  time.Time
}

func (p *providerLoginCallbackPhase) prepareOAuth2RoleSnapshot(ctx context.Context, assertion sso.ProtocolAssertion, recipient providerLoginCallbackRecipient) (*providerLoginOAuth2RoleSnapshotWire, *identity.FeatureField, error) {
	if p.oauthRoleMapping == nil || assertion.ProviderSubject != recipient.account.Account.Subject {
		return nil, nil, sso.ErrForbidden
	}
	roles, snapshot, err := p.oauthRoleMapping.desiredRoles(assertion, p.riskAdmissionTime())
	if err != nil {
		return nil, nil, err
	}
	evidence, err := assertion.RoleSnapshot.Spec()
	if err != nil || evidence.ObservedAt.Before(p.found.ObservedAt) {
		return nil, nil, sso.ErrForbidden
	}
	row := p.found.Row
	input := organization.ProviderRoleGrantInput{Scope: organization.ProviderRoleGrantScope{
		TenantID: row.TenantID, OrganizationID: organization.ID(row.OrganizationID), UserID: recipient.account.Account.UserID, ProviderID: organization.ID(row.ProviderID)},
		MemberVersion: recipient.member.Actor.Version, MappingVersion: row.MappingVersion,
		OriginalFlowStartedAt: p.roleSyncStartedAt(), TimeEvidence: snapshot, RoleIDs: roles}
	grants, err := organization.NewOAuth2ProviderRoleGrantSet(input)
	if err != nil {
		return nil, nil, sso.ErrForbidden
	}
	planned, err := p.service.router.organizations.PrepareOAuth2ProviderRoleSnapshotUpdate(ctx, grants, recipient.member, row.ProviderVersion)
	if errors.Is(err, organization.ErrConflict) || errors.Is(err, organization.ErrForbidden) {
		return nil, nil, sso.ErrForbidden
	}
	if err != nil {
		return nil, nil, err
	}
	wire := &providerLoginOAuth2RoleSnapshotWire{Scope: input.Scope, MemberVersion: input.MemberVersion, MappingVersion: input.MappingVersion,
		OriginalFlowStartedAt: input.OriginalFlowStartedAt, RoleIDs: slices.Clone(roles), Member: recipient.member,
		Generation: row.ProviderVersion, ExpectedOrganizationVersion: planned.ExpectedOrganizationVersion(),
		Evidence: providerLoginOAuth2RoleEvidenceWire{SnapshotUnixSeconds: evidence.SnapshotUnixSeconds, ObservedAt: evidence.ObservedAt,
			ValidUntil: evidence.ValidUntil, ResourceValidUntil: evidence.ResourceValidUntil, CallbackValidUntil: evidence.CallbackValidUntil}}
	_, field, err := p.restoreOAuth2RoleSnapshot(wire, recipient.account)
	return wire, field, err
}

func (p *providerLoginCallbackPhase) restoreOAuth2RoleSnapshot(wire *providerLoginOAuth2RoleSnapshotWire, account kernel.ProviderAccountAdmission) (organizationpg.OAuth2ProviderRoleSnapshotUpdate, *identity.FeatureField, error) {
	var absent organizationpg.OAuth2ProviderRoleSnapshotUpdate
	if p.oauthRoleMapping == nil || p.oauth2 == nil || wire == nil || p.member != nil || p.oauthJITPolicy != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	row := p.found.Row
	if wire.Scope.TenantID != row.TenantID || wire.Scope.OrganizationID != organization.ID(row.OrganizationID) || wire.Scope.ProviderID != organization.ID(row.ProviderID) ||
		wire.Scope.UserID != account.Account.UserID || wire.Generation != row.ProviderVersion || wire.MappingVersion != row.MappingVersion ||
		!wire.OriginalFlowStartedAt.Equal(p.roleSyncStartedAt()) || wire.Member.Version != p.authority.organization.Version ||
		wire.Member.CredentialVersion != p.authority.organization.CredentialVersion {
		return absent, nil, identity.ForbiddenError{}
	}
	proof := wire.Evidence
	evidence, err := sso.NewOAuthRoleSnapshotEvidence(sso.OAuthRoleSnapshotEvidenceSpec{Policy: p.oauthRoleMapping.proof,
		Provenance: sso.AttributeProvenance{ProviderID: sso.ProviderID(row.ProviderID), ProviderProfileVersion: row.ProviderVersion,
			Issuer: p.original.Issuer, Source: sso.AttributeSourceOAuthIdentityEndpoint},
		OrganizationID: organization.ID(row.OrganizationID), ProviderSubject: account.Account.Subject, MappingVersion: row.MappingVersion,
		SnapshotUnixSeconds: proof.SnapshotUnixSeconds, ObservedAt: proof.ObservedAt, ValidUntil: proof.ValidUntil,
		ResourceValidUntil: proof.ResourceValidUntil, CallbackValidUntil: proof.CallbackValidUntil})
	if err != nil || evidence.ValidateAt(p.riskAdmissionTime()) != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	for _, role := range wire.RoleIDs {
		if !slices.ContainsFunc(p.oauthRoleMapping.rules, func(rule StaticOAuth2RoleRule) bool { return rule.RoleID == role }) {
			return absent, nil, identity.ForbiddenError{}
		}
	}
	at, err := evidence.SnapshotAt()
	if err != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	policy, _ := p.oauthRoleMapping.proofSpec.RoleSnapshot.Spec()
	snapshot, err := organization.NewOAuth2ProviderRoleSnapshot(organization.OAuth2ProviderRoleSnapshotSpec{
		EndpointContractID: organization.ID(policy.EndpointContractID), PolicyVersion: p.oauthRoleMapping.proofSpec.Version, SnapshotAt: at})
	if err != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	grants, err := organization.NewOAuth2ProviderRoleGrantSet(organization.ProviderRoleGrantInput{Scope: wire.Scope,
		MemberVersion: wire.MemberVersion, MappingVersion: wire.MappingVersion, OriginalFlowStartedAt: wire.OriginalFlowStartedAt,
		TimeEvidence: snapshot, RoleIDs: wire.RoleIDs})
	if err != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	update, err := organizationpg.NewOAuth2ProviderRoleSnapshotUpdate(grants, wire.Member, wire.Generation, wire.ExpectedOrganizationVersion)
	if err != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	field, err := update.Field()
	if err != nil {
		return absent, nil, identity.ForbiddenError{}
	}
	return update, &field, nil
}
