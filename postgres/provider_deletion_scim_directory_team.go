package postgres

import (
	"context"
	"encoding/base64"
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

// ProviderDeletionSCIMDirectoryTeamTarget selects one complete, case-sensitive
// retained directory-team contribution and its exact active source version.
// The target confers no provider, directory or organization authority.
type ProviderDeletionSCIMDirectoryTeamTarget struct {
	ConnectionID, GroupID, TeamID organization.ID
	UserID                        identity.UserID
	ExpectedVersion               uint64
}

// RetireProviderSCIMDirectoryTeamGrant makes one retained directory-team grant
// inactive without erasing its history or changing local membership. The current
// operator must have provider-deletion authority and explicitly select
// WithProviderDeletionSCIMRetirement. Legal holds permit this non-erasing
// retirement; the directory consumer remains pending. Repeat the original
// arguments after an unknown COMMIT. Failed names only a proved noncommit of
// this same original target, never a mutable grant-state recovery shortcut.
func (s *ProviderService) RetireProviderSCIMDirectoryTeamGrant(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, target ProviderDeletionSCIMDirectoryTeamTarget, failed identity.CommandID,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, target.ExpectedVersion, failed)
	if err != nil {
		return zero, err
	}
	if s.deletionSCIM == nil {
		return zero, sso.ErrForbidden
	}
	scope := organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope{
		Scope: organizationpg.DirectoryTeamGrantScope{TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization),
			ProviderID: organization.ID(provider), ConnectionID: target.ConnectionID, GroupID: target.GroupID, TeamID: target.TeamID, UserID: target.UserID},
		CascadeID: parsed, CascadeGeneration: generation, ExpectedVersion: target.ExpectedVersion,
	}
	if _, err := scope.Scope.RecordID(); err != nil || target.ExpectedVersion == 0 {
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
	phase.scimDirectoryTeam = &providerDeletionSCIMDirectoryTeamWork{scope: scope, fields: fields}
	result, err := phase.execute(ctx)
	if err != nil {
		return result, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type providerDeletionSCIMDirectoryTeamWork struct {
	scope  organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope
	fields []identity.FeatureField
}

func (p providerDeletionSCIMDirectoryTeamWork) appendSelector(selector []byte) []byte {
	record, _ := p.scope.Scope.RecordID()
	selector = append(append(selector, 0), record...)
	return strconv.AppendUint(append(selector, 0), p.scope.ExpectedVersion, 10)
}

func (p *providerDeletionSessionAckPhase) requireSCIMDirectoryTeamSource(ctx context.Context, w kernel.Work) error {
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
	scope := p.scimDirectoryTeam.scope
	if source.generation != scope.SourceGeneration || source.mappingVersion != scope.MappingVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) applySCIMDirectoryTeamRetirement(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, p.binding, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireSCIMDirectoryTeamSource(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	scope := p.scimDirectoryTeam.scope
	result, err := p.service.config.Organizations.RetireSSOProviderDirectoryTeamGrant(ctx, w, p, c, scope, p.admission.organization)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if result.Version != scope.ExpectedVersion+1 {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: scope.ExpectedVersion, AfterVersion: result.Version}, nil
}

func (p *providerDeletionSessionAckPhase) checkSCIMDirectoryTeamRetirement(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, p.binding, true); err != nil {
		return err
	}
	if err := p.service.config.Organizations.RequireSSOProviderDirectoryTeamGrantRetirement(ctx, w, p, c, p.scimDirectoryTeam.scope, p.admission.organization); err != nil {
		return err
	}
	if err := p.requireSCIMDirectoryTeamSource(ctx, w); err != nil {
		return err
	}
	return requireProviderAdminSessionDeadline(ctx, w, p.admission, true)
}
