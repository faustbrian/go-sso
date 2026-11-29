package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSCIMMembershipGrantTarget selects one retained contribution
// incarnation. An ordinary current member requires an exact independently
// active provider contribution as Survivor. Same-provider siblings do not
// preserve independent authority. These selectors confer no authority.
type ProviderDeletionSCIMMembershipGrantTarget struct {
	ConnectionID, ResourceID organization.ID
	UserID                   identity.UserID
	MemberVersion            uint64
	ExpectedVersion          uint64
	Survivor                 organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor
}

// RetireProviderSCIMMembershipGrant retires one exact directory membership
// contribution without removing effective organization membership or advancing
// membership, organization or policy epochs. The organization owner enforces
// independent-survivor, protected-role and obsolete-incarnation rules. The
// current operator must have provider-deletion authority and explicitly select
// WithProviderDeletionSCIMRetirement. Holds and directory consumers are retained.
// Repeat the original arguments after an unknown COMMIT; only the original
// native journal resolves that outcome. Failed names a proved noncommit of the
// same original target, not a later observation of the contribution.
func (s *ProviderService) RetireProviderSCIMMembershipGrant(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, target ProviderDeletionSCIMMembershipGrantTarget, failed identity.CommandID,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, target.ExpectedVersion, failed)
	if err != nil {
		return zero, err
	}
	if s.deletionSCIM == nil {
		return zero, sso.ErrForbidden
	}
	scope := organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope{
		Source: organizationpg.DirectoryMembershipSource{TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization),
			ProviderID: organization.ID(provider), ConnectionID: target.ConnectionID, ResourceID: target.ResourceID, UserID: target.UserID},
		MemberVersion: target.MemberVersion, ExpectedVersion: target.ExpectedVersion, Survivor: target.Survivor,
		CascadeID: parsed, CascadeGeneration: generation,
	}
	if _, err := scope.RecordID(); err != nil || target.ExpectedVersion == 0 {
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
	phase.scimMembershipGrant = &providerDeletionSCIMMembershipGrantWork{scope: scope, fields: fields}
	result, err := phase.execute(ctx)
	if err != nil {
		return result, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type providerDeletionSCIMMembershipGrantWork struct {
	scope  organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope
	fields []identity.FeatureField
	result organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementResult
}

func (p providerDeletionSCIMMembershipGrantWork) appendSelector(selector []byte) []byte {
	record, _ := p.scope.RecordID()
	selector = append(append(selector, 0), record...)
	selector = strconv.AppendUint(append(selector, 0), p.scope.ExpectedVersion, 10)
	peer, _ := json.Marshal(p.scope.Survivor)
	return append(append(selector, 0), peer...)
}

func (p *providerDeletionSessionAckPhase) requireSCIMMembershipGrantSource(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, lockProviderDeletionSCIMMembershipSourceSQL, p.scimMembershipSourceArgs()...)
	if err != nil {
		return err
	}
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
	scope := p.scimMembershipGrant.scope
	if source.generation != scope.SourceGeneration || source.mappingVersion != scope.MappingVersion {
		return identity.ForbiddenError{}
	}
	return requireProviderAdminSessionDeadline(ctx, w, p.admission, true)
}

func (p *providerDeletionSessionAckPhase) applySCIMMembershipGrantRetirement(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	// The organization participant owns its NO KEY UPDATE locks. Identity
	// session fences precede it, without a conflicting organization SHARE fence.
	if err := requireProviderAdminSessionIdentity(ctx, w, p, c, p.service.config, p.admission, p.binding); err != nil {
		return identity.FeatureReceipt{}, err
	}
	work := p.scimMembershipGrant
	result, err := p.service.config.Organizations.RetireSSOProviderDirectoryMembershipGrant(ctx, w, p, c, work.scope, p.admission.organization)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if result.Version != work.scope.ExpectedVersion+1 {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	work.result = result
	if err := p.requireSCIMMembershipGrantSource(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: work.scope.ExpectedVersion, AfterVersion: result.Version}, nil
}

func (p *providerDeletionSessionAckPhase) checkSCIMMembershipGrantRetirement(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := requireProviderAdminSessionIdentity(ctx, w, p, c, p.service.config, p.admission, p.binding); err != nil {
		return err
	}
	work := p.scimMembershipGrant
	if err := p.service.config.Organizations.RequireSSOProviderDirectoryMembershipGrantRetirement(ctx, w, p, c, work.scope, p.admission.organization, work.result); err != nil {
		return err
	}
	return p.requireSCIMMembershipGrantSource(ctx, w)
}
