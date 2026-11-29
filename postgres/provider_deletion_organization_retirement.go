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
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// WithProviderDeletionOrganizationRetirement enables held-safe native role
// retirement. Install the organization retirement and batch-proof histories
// first. No organization acknowledgement or HTTP route is selected here.
func (s *ProviderService) WithProviderDeletionOrganizationRetirement() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil || s.config.Organizations == nil {
		return nil, sso.ErrInvalidInput
	}
	bound := *s
	bound.deletionOrganizationRoles = true
	return &bound, nil
}

// ProviderDeletionOrganizationRetirementResult reports an exact native command
// and its original batch result, not the latest mutable cursor.
type ProviderDeletionOrganizationRetirementResult struct {
	// Command is the native retirement attempt outcome.
	Command identity.CommandResult
	// Batch is populated only after the exact committed proof is verified.
	Batch organizationpg.SSOProviderDeletionRoleRetirementResult
}

// ProviderDeletionOrganizationProgress reports current native activity; its
// zero value means no batch has committed. Exhaustion is not acknowledgement.
type ProviderDeletionOrganizationProgress struct {
	// Revision is the current organization-owned checkpoint revision.
	Revision uint64
	// Exhausted reports that this checkpoint reached the last source link.
	Exhausted bool
}

// RetireProviderOrganizationRoleLinks retires up to 64 original provider
// role links without erasing their history. ExpectedRevision is zero to
// start. Repeat the exact inputs after an uncertain reply; the original
// batch is replayable even after later batches. Failed selects a proved
// noncommit of this revision by the same operator. The organization consumer
// and provider remain pending, and no other roles or domains are changed.
func (s *ProviderService) RetireProviderOrganizationRoleLinks(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation, expectedRevision uint64, failed identity.CommandID,
) (ProviderDeletionOrganizationRetirementResult, error) {
	var out ProviderDeletionOrganizationRetirementResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, expectedRevision, failed)
	if err != nil {
		return out, err
	}
	if !s.deletionOrganizationRoles {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	phase, err := s.openProviderDeletionOrganization(ctx, provider, parsed, generation, expectedRevision, failed)
	if err != nil {
		return out, err
	}
	if expectedRevision > 0 {
		progress, err := phase.organizationRetirementProgress(ctx)
		if err != nil {
			return out, providerError(ctx, err)
		}
		// An older revision may be an exact replay. A future revision
		// cannot name a batch and must not reserve a command.
		if expectedRevision > progress.Revision {
			if _, err := s.admitDelete(ctx); err != nil {
				return out, err
			}
			return out, sso.ErrConflict
		}
	}
	out.Command, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionOrganizationRetirementResult{}, err
	}
	receipt, found, err := s.config.Organizations.ObserveSSOProviderRoleRetirementReceipt(ctx, out.Command.Binding.CommandID, phase.orgRoles.scope)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if !found {
		return out, identity.UnknownCommitError{CommandID: out.Command.Binding.CommandID}
	}
	if receipt.CommandID != out.Command.Binding.CommandID || receipt.Scope != phase.orgRoles.scope || !phase.orgRoles.matchesBatch(receipt.Result) {
		return out, sso.ErrUnavailable
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionOrganizationRetirementResult{}, err
	}
	out.Batch = receipt.Result
	return out, nil
}

// ObserveProviderOrganizationRoleRetirement reads the exact provider's latest
// native progress, with current deletion authorization and no mutation. It
// cannot substitute for a receipt for an earlier batch.
func (s *ProviderService) ObserveProviderOrganizationRoleRetirement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64,
) (ProviderDeletionOrganizationProgress, error) {
	var zero ProviderDeletionOrganizationProgress
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, "")
	if err != nil {
		return zero, err
	}
	if !s.deletionOrganizationRoles {
		return zero, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	phase, err := s.openProviderDeletionOrganization(ctx, provider, parsed, generation, 0, "")
	if err != nil {
		return zero, err
	}
	progress, err := phase.organizationRetirementProgress(ctx)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return progress, nil
}

type providerDeletionOrganizationRoleWork struct {
	scope  organizationpg.SSOProviderDeletionRoleRetirementScope
	fields []identity.FeatureField
}

func (p *providerDeletionOrganizationRoleWork) matchesBatch(batch organizationpg.SSOProviderDeletionRoleRetirementResult) bool {
	return batch.Revision == p.scope.ExpectedRevision+1 && batch.Retired <= 64 && batch.Exhausted == (batch.Retired < 64)
}

func (p *providerDeletionSessionAckPhase) organizationRetirementProgress(ctx context.Context) (ProviderDeletionOrganizationProgress, error) {
	var zero ProviderDeletionOrganizationProgress
	scope := p.orgRoles.scope
	checkpoint, found, err := p.service.config.Organizations.ObserveSSOProviderRoleRetirementCheckpoint(ctx, scope)
	if err != nil || !found {
		return zero, err
	}
	if checkpoint.Scope != scope || checkpoint.Revision == 0 {
		return zero, identity.UnavailableError{}
	}
	return ProviderDeletionOrganizationProgress{Revision: checkpoint.Revision, Exhausted: checkpoint.Exhausted}, nil
}

func (s *ProviderService) parseProviderDeletionOrganizationInput(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation, expectedRevision uint64, failed identity.CommandID,
) (identity.CascadeID, error) {
	if s == nil || s.pool == nil || ctx == nil || !providerID(string(provider)) || generation == 0 || expectedRevision == math.MaxUint64 {
		return "", sso.ErrInvalidInput
	}
	parsed, err := identity.ParseCascadeID(string(cascade))
	if err != nil {
		return "", sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(failed)); failed != "" && err != nil {
		return "", sso.ErrInvalidInput
	}
	return parsed, nil
}

func (s *ProviderService) openProviderDeletionOrganization(ctx context.Context, provider sso.ProviderID, cascade identity.CascadeID,
	generation, expectedRevision uint64, failed identity.CommandID,
) (*providerDeletionSessionAckPhase, error) {
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return nil, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	phase := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: cascade, Generation: generation}}
	source, err := readProviderDeletionOrganizationSource(s.pool.Raw().QueryRow(ctx, selectProviderDeletionOrganizationSourceSQL, phase.organizationRetirementArgs()...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, sso.ErrForbidden
	}
	if err != nil {
		return nil, providerError(ctx, err)
	}
	scope := organizationpg.SSOProviderDeletionRoleRetirementScope{
		TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization), ProviderID: organization.ID(provider),
		CascadeID: cascade, CascadeGeneration: generation, SourceGeneration: source.generation, MappingVersion: source.mappingVersion,
		ExpectedRevision: expectedRevision,
	}
	fields, err := scope.Fields()
	if err != nil {
		return nil, providerError(ctx, err)
	}
	phase.orgRoles = &providerDeletionOrganizationRoleWork{scope: scope, fields: fields}
	return phase, nil
}

func (p *providerDeletionSessionAckPhase) organizationRetirementArgs() []any {
	contract := p.service.deletion.ConsumerContracts["organization"]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
}

func (p *providerDeletionSessionAckPhase) retireProviderOrganizationRoleLinks(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.lockProviderDeletionOrganizationSource(w.Query(ctx, lockProviderDeletionOrganizationSourceSQL, p.organizationRetirementArgs()...)); err != nil {
		return zero, err
	}
	batch, err := p.service.config.Organizations.RetireSSOProviderRoleLinksWithReceipt(ctx, w, p, c, p.orgRoles.scope, p.admission.organization)
	if err != nil {
		return zero, err
	}
	if !p.orgRoles.matchesBatch(batch) {
		return zero, identity.UnavailableError{}
	}
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) lockProviderDeletionOrganizationSource(rows *kernel.WorkRows, err error) error {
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
	if source.generation != p.orgRoles.scope.SourceGeneration || source.mappingVersion != p.orgRoles.scope.MappingVersion {
		return identity.ForbiddenError{}
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}
