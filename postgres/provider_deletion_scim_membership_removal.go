package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSCIMMembershipTarget selects the exact retained managed
// connection and User, the current membership incarnation, and its source
// grant. These versions are checked on the primary; they confer no authority.
type ProviderDeletionSCIMMembershipTarget struct {
	ConnectionID                       scim.ConnectionID
	ResourceID                         string
	UserID                             identity.UserID
	ConnectionVersion, ResourceVersion uint64
	MemberVersion, ContributionVersion uint64
}

// RemoveProviderSCIMMembership removes the selected ordinary organization
// membership when its last active grant matches a revoked managed connection
// with retained RemoveMembership policy. The operator must have current
// provider-deletion permission and enable WithProviderDeletionSCIMRetirement.
// The global user, other memberships, and SCIM data are not deleted. Repeat
// the original arguments after an unknown COMMIT; failed identifies only a
// proved noncommit of the same target. This is not a directory acknowledgement.
func (s *ProviderService) RemoveProviderSCIMMembership(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, target ProviderDeletionSCIMMembershipTarget, failed identity.CommandID,
) (identity.CommandResult, error) {
	return s.withdrawProviderSCIMMembership(ctx, provider, cascade, generation, target, failed, false)
}

// RetireProviderSCIMMembershipSource withdraws one exact contribution under its
// retained managed SCIM removal policy while another current grant remains.
// Another connection of the deleted provider qualifies here only to keep the
// existing member intact until the last-source operation. If this is the last
// current grant, use RemoveProviderSCIMMembership instead. The service must be
// selected with WithProviderDeletionSCIMRetirement and authenticate a current
// deletion operator. Retry unknown commits with identical arguments; failed
// identifies a proved noncommit of this operation and target.
func (s *ProviderService) RetireProviderSCIMMembershipSource(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, target ProviderDeletionSCIMMembershipTarget, failed identity.CommandID,
) (identity.CommandResult, error) {
	return s.withdrawProviderSCIMMembership(ctx, provider, cascade, generation, target, failed, true)
}

func (s *ProviderService) withdrawProviderSCIMMembership(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, target ProviderDeletionSCIMMembershipTarget, failed identity.CommandID, sourceOnly bool,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, target.ContributionVersion, failed)
	if err != nil {
		return zero, err
	}
	if s.deletionSCIM == nil {
		return zero, sso.ErrForbidden
	}
	scope := organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope{
		Source: organizationpg.DirectoryMembershipSource{TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization),
			ProviderID: organization.ID(provider), ConnectionID: organization.ID(target.ConnectionID), ResourceID: organization.ID(target.ResourceID), UserID: target.UserID},
		MemberVersion: target.MemberVersion, ExpectedVersion: target.ContributionVersion, ConnectionVersion: target.ConnectionVersion, ResourceVersion: target.ResourceVersion,
		CascadeID: parsed, CascadeGeneration: generation,
	}
	if _, err := scimMembershipPolicyScope(scope).Fields(); err != nil || target.MemberVersion == math.MaxUint64 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	phase := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: parsed, Generation: generation}}
	source, err := readProviderDeletionOrganizationSource(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMMembershipSourceSQL, phase.scimMembershipSourceArgs()...))
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	scope.SourceGeneration, scope.MappingVersion = source.generation, source.mappingVersion
	fields, err := scope.Fields()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	phase.scimMembership = &providerDeletionSCIMMembershipWork{scope: scope, fields: fields, sourceOnly: sourceOnly}
	result, err := phase.execute(ctx)
	if err != nil {
		return result, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type providerDeletionSCIMMembershipWork struct {
	scope        organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope
	fields       []identity.FeatureField
	sourceOnly   bool
	result       organizationpg.SSOProviderDeletionDirectoryMembershipRemovalResult
	sourceResult organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementResult
}

func (p providerDeletionSCIMMembershipWork) appendSelector(selector []byte) []byte {
	selector = append(selector, 0)
	selector = append(selector, p.scope.RecordID()...)
	for _, version := range []uint64{p.scope.ExpectedVersion, p.scope.ConnectionVersion, p.scope.ResourceVersion} {
		selector = strconv.AppendUint(append(selector, 0), version, 10)
	}
	return selector
}

func scimMembershipPolicyScope(s organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) scimpg.SSOProviderDeletionManagedMembershipRemovalScope {
	return scimpg.SSOProviderDeletionManagedMembershipRemovalScope{
		Scope: scim.ConnectionScope{TenantID: s.Source.TenantID, OrganizationID: s.Source.OrganizationID,
			ProviderID: scim.ProviderID(s.Source.ProviderID), ProviderConnectionID: scim.ConnectionID(s.Source.ConnectionID)},
		CascadeID: s.CascadeID, CascadeGeneration: s.CascadeGeneration, ResourceID: string(s.Source.ResourceID), UserID: s.Source.UserID,
		ConnectionVersion: s.ConnectionVersion, ResourceVersion: s.ResourceVersion, MemberVersion: s.MemberVersion, ContributionVersion: s.ExpectedVersion,
	}
}

func (p *providerDeletionSessionAckPhase) scimMembershipSourceArgs() []any {
	contract := p.service.deletion.ConsumerContracts["scim/organization"]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
}

const providerDeletionSCIMMembershipScopeSQL = providerDeletionOriginalSourceSQL + `
 AND u.consumer_id='scim/organization' AND u.state IN ('pending','applied')
 AND u.contract_version=$7 AND u.contract_fingerprint=$8`

const selectProviderDeletionSCIMMembershipSourceSQL = `SELECT c.aggregate_version::text,COALESCE(p.metadata_mapping_version,p.mapping_version)::text` + providerDeletionSCIMMembershipScopeSQL

const lockProviderDeletionSCIMMembershipSourceSQL = selectProviderDeletionSCIMMembershipSourceSQL + ` AND u.state='pending' FOR SHARE OF p,c,e,u`

// RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy implements the
// registered organization participant's policy seam. The organization owner
// already holds its canonical locks. Recheck the pending SSO cascade and the
// SCIM policy in this original Work without renewing the actor's observation.
func (p *providerDeletionSessionAckPhase) RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(ctx context.Context, w kernel.Work,
	c identity.Command, s organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope,
) error {
	if p.scimMembership == nil || p.service.deletionSCIM == nil || s != p.scimMembership.scope || c != p.command {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	rows, err := w.Query(ctx, lockProviderDeletionSCIMMembershipSourceSQL, p.scimMembershipSourceArgs()...)
	if err != nil {
		return err
	}
	if err := p.requireSCIMMembershipSource(rows, s); err != nil {
		return err
	}
	policyScope := scimMembershipPolicyScope(s)
	if p.scimMembership.sourceOnly {
		err = p.service.deletionSCIM.RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy(ctx, w, p, c, policyScope)
	} else {
		err = p.service.deletionSCIM.RequireSSOProviderDeletionManagedMembershipRemovalPolicy(ctx, w, p, c, policyScope)
	}
	if err != nil {
		return err
	}
	return requireProviderAdminSessionDeadline(ctx, w, p.admission, true)
}

func (p *providerDeletionSessionAckPhase) requireSCIMMembershipSource(rows *kernel.WorkRows, s organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) error {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	source, err := readProviderDeletionOrganizationSource(rows)
	if err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if source.generation != s.SourceGeneration || source.mappingVersion != s.MappingVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) applySCIMMembershipWithdrawal(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := requireProviderAdminSessionIdentity(ctx, w, p, c, p.service.config, p.admission, p.binding); err != nil {
		return identity.FeatureReceipt{}, err
	}
	work := p.scimMembership
	if work.sourceOnly {
		result, err := p.service.config.Organizations.RetireSSOProviderDirectoryMembershipSource(ctx, w, p, c, work.scope, p.admission.organization)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		work.sourceResult = result
		return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: work.scope.ExpectedVersion, AfterVersion: result.Version}, nil
	}
	result, err := p.service.config.Organizations.RemoveSSOProviderDirectoryMembership(ctx, w, p, c, work.scope, p.admission.organization)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	work.result = result
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: work.scope.ExpectedVersion, AfterVersion: result.Version}, nil
}

func (p *providerDeletionSessionAckPhase) checkSCIMMembershipWithdrawal(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := requireProviderAdminSessionIdentity(ctx, w, p, c, p.service.config, p.admission, p.binding); err != nil {
		return err
	}
	work := p.scimMembership
	if work.sourceOnly {
		return p.service.config.Organizations.RequireSSOProviderDirectoryMembershipSourceRetirement(ctx, w, p, c, work.scope, p.admission.organization, work.sourceResult)
	}
	return p.service.config.Organizations.RequireSSOProviderDirectoryMembershipRemoval(ctx, w, p, c, work.scope, p.admission.organization, work.result)
}
