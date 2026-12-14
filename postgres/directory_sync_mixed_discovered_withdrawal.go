package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ApplyDiscoveredWithdrawal adopts at most one explicitly inactive or deleted
// mapped User with an active contribution from this exact source. It requires a
// retained mixed service and the existing mixed Apply and child permissions.
// No delta, child identity or generation identity is accepted from the caller.
// An existing pending original is resumed before any inventory read or selection.
//
// New selection uses two authenticated, bounded whole User inventories, exact
// local-link/mapping agreement and two contribution observations. Omission,
// unknown activity, an over-budget inventory or no eligible User grants no
// withdrawal authority and returns ErrDirectoryReconciliation without progress.
// Budget must meet the native source's configured resource and byte ceilings.
//
// The original child/revision is sealed into the existing generation before
// child effects. Retry this method with the same provider after interruption;
// it reopens that original, never reselects or rebinds it. Existing child Work
// fences current source, provider and policy before any membership effect.
// Cancellation recovers only an already committed original prefix, or closes
// an authenticated unstarted adoption without a child effect. The latter still
// returns ErrDirectoryReconciliation and no checkpoint. This is not a
// connection-wide reconciliation pass and never finishes an active generation.
func (s *DirectoryMixedSyncService) ApplyDiscoveredWithdrawal(ctx context.Context, provider sso.ProviderID, budget scim.SnapshotBudget) (sso.DirectoryApplyResult, error) {
	return s.applyDiscoveredWithdrawal(ctx, provider, budget, s.readDiscoveredWithdrawalInventory)
}

func (s *DirectoryMixedSyncService) applyDiscoveredWithdrawal(ctx context.Context, provider sso.ProviderID, budget scim.SnapshotBudget,
	readSelection directoryDiscoveredWithdrawalReader) (out sso.DirectoryApplyResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = sso.DirectoryApplyResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || s.custody == nil || ctx == nil || !providerID(string(provider)) || budget.Resources < 1 || budget.Bytes < 1 {
		return out, sso.ErrInvalidInput
	}
	core := s.core
	ctx, cancel := context.WithTimeout(ctx, core.scope.MaximumDuration)
	defer cancel()
	var id string
	if err := core.pool.Raw().QueryRow(ctx, directoryReadDiscoveredWithdrawalGenerationSQL,
		string(core.scope.TenantID), string(core.scope.OrganizationID), string(provider), core.scope.ConnectionID).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, sso.ErrForbidden
		}
		return out, providerError(ctx, err)
	}
	stored, err := readDirectoryGeneration(ctx, core.pool, identity.CommandID(id), core.scope.TenantID, string(core.scope.OrganizationID), core.scope.ConnectionID)
	if err != nil {
		return out, providerError(ctx, err)
	}
	resumer := *s
	resumer.discoveredWithdrawal = true
	if stored.current.State != DirectorySyncRunning {
		return resumer.ResumeGeneration(ctx, stored.current.ID)
	}
	generation := stored.current
	batch, resolved, err := core.resolveOpaqueBatch(ctx, generation.ID, sso.DirectoryDeltaBatch{
		TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ConnectionID: core.scope.ConnectionID,
		ProviderID: provider, MappingVersion: generation.MappingVersion, PredecessorCheckpoint: generation.Checkpoint,
	})
	if err != nil {
		return out, err
	}
	if resolved.stored != stored || generation.Mode != DirectorySyncApply {
		return out, sso.ErrDirectoryReconciliation
	}
	ctx, finish := context.WithDeadline(ctx, resolved.admission.validUntil)
	defer finish()
	currentProvider, err := core.readDirectoryDriftProvider(ctx, generation)
	if err != nil {
		return out, err
	}
	selection, err := readSelection(ctx, batch, resolved, budget)
	if err != nil {
		return out, err
	}
	base := selection.base
	if base != nil {
		request := DirectoryMixedApplyRequest{GenerationID: generation.ID, ProviderID: provider, MappingVersion: batch.MappingVersion,
			PredecessorCheckpoint: batch.PredecessorCheckpoint, Deltas: base.batch.Deltas}
		base.pendingOriginal, err = s.custody.seal(ctx, base, request)
		if err != nil {
			return out, err
		}
		defer clear(base.pendingOriginal)
	}
	if err := selection.recheck(ctx); err != nil {
		return out, err
	}
	if base != nil {
		current, err := core.organizations.ObserveDirectoryMembershipAttribution(ctx, selection.target)
		if err != nil || !reflect.DeepEqual(current, selection.attribution) {
			return out, sso.ErrDirectoryReconciliation
		}
	}
	if err := core.recheckDirectoryDrift(ctx, batch, resolved, currentProvider); err != nil {
		return out, err
	}
	if err := s.recheckDiscoveredWithdrawalPermission(ctx, generation.ID, batch, &resolved.admission); err != nil {
		return out, err
	}
	if base == nil {
		return out, sso.ErrDirectoryReconciliation
	}
	base.admission = resolved.admission
	if err := base.adoptDiscoveredWithdrawal(ctx); err != nil {
		return out, err
	}
	return resumer.ResumeGeneration(ctx, generation.ID)
}

func (s *DirectoryMixedSyncService) readDiscoveredWithdrawalInventory(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution,
	budget scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error) {
	var selection directoryDiscoveredWithdrawalSelection
	first, err := s.core.config.Source.ReadDirectoryUserInventory(ctx, resolved.admission.source, budget)
	if err != nil {
		return selection, providerError(ctx, err)
	}
	selection.base, selection.target, selection.attribution, err = s.selectDiscoveredWithdrawal(ctx, batch, resolved, first)
	if err != nil {
		return directoryDiscoveredWithdrawalSelection{}, err
	}
	selection.recheck = func(ctx context.Context) error {
		second, err := s.core.config.Source.ReadDirectoryUserInventory(ctx, resolved.admission.source, budget)
		if err != nil {
			return providerError(ctx, err)
		}
		if first.Complete != second.Complete || !slices.Equal(first.Users, second.Users) {
			return sso.ErrDirectoryReconciliation
		}
		return nil
	}
	return selection, nil
}

func (s *DirectoryMixedSyncService) selectDiscoveredWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, inventory scimpostgres.DirectoryUserInventory) (*directorySyncChild, organizationpg.DirectoryMembershipSource, organizationpg.DirectoryMembershipAttribution, error) {
	if !inventory.Complete {
		return nil, organizationpg.DirectoryMembershipSource{}, organizationpg.DirectoryMembershipAttribution{}, nil
	}
	return s.selectDiscoveredWithdrawalEntries(ctx, batch, resolved, inventory.Users)
}

func (s *DirectoryMixedSyncService) selectDiscoveredWithdrawalEntries(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, entries []scimpostgres.DirectoryUserInventoryEntry) (*directorySyncChild, organizationpg.DirectoryMembershipSource, organizationpg.DirectoryMembershipAttribution, error) {
	var target organizationpg.DirectoryMembershipSource
	var attribution organizationpg.DirectoryMembershipAttribution
	for _, entry := range entries {
		var state sso.DirectoryUserDeprovisionState
		switch entry.State {
		case scimpostgres.DirectoryMembershipUserInactive:
			state = sso.DirectoryUserInactive
		case scimpostgres.DirectoryMembershipUserDeleted:
			state = sso.DirectoryUserDeleted
		default:
			continue
		}
		id, err := identity.NewCommandID()
		if err != nil {
			return nil, target, attribution, sso.ErrUnavailable
		}
		delta, err := sso.NewDirectoryUserDeprovisionDelta(id, entry.ResourceID, string(entry.Revision), state)
		if err != nil {
			return nil, target, attribution, sso.ErrForbidden
		}
		selected := batch
		selected.Deltas = []sso.DirectoryDelta{delta}
		mapped, err := s.mapping.MapDirectoryMixedDelta(selected)
		if err != nil {
			continue // Unselected resources do not acquire a mapping by discovery.
		}
		if len(mapped.Children) != 1 {
			return nil, target, attribution, sso.ErrForbidden
		}
		user, ok := mapped.Children[0].User()
		if !ok || user.UserID != entry.UserID || user.ResourceID != entry.ResourceID {
			return nil, target, attribution, sso.ErrForbidden
		}
		target = organizationpg.DirectoryMembershipSource{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
			ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
			ResourceID: organization.ID(entry.ResourceID), UserID: entry.UserID}
		attribution, err = s.core.organizations.ObserveDirectoryMembershipAttribution(ctx, target)
		if err != nil {
			return nil, target, attribution, providerError(ctx, err)
		}
		if !attribution.Membership.ContributionActive {
			continue
		}
		base, err := s.core.prepareProfileBatch(ctx, resolved.stored.current.ID, mapped.Source, &resolved, true, func(commitment [32]byte) [32]byte {
			return directoryMixedCommitment(commitment, mapped.Children)
		})
		return base, target, attribution, err
	}
	return nil, target, attribution, nil
}

func (s *DirectoryMixedSyncService) recheckDiscoveredWithdrawalPermission(ctx context.Context, id identity.CommandID, batch sso.DirectoryDeltaBatch, admission *directoryEdgeAdmission) error {
	core := s.core
	decision := core.applyDecision(core.scope.Clock.Now().UTC(), id, batch, admission.bindings.ActorID)
	evidence, err := core.config.ApplyAuthorization.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), admission.epoch)
	if err != nil {
		return providerError(ctx, err)
	}
	if !reflect.DeepEqual(evidence.Context, decision) || evidence.Decision.Outcome != authorization.Allow || evidence.Decision.Revision != decision.PolicyRevision || evidence.ActorAuthorizationVersion != admission.epoch {
		return sso.ErrForbidden
	}
	if evidence.ValidUntil.Before(admission.validUntil) {
		admission.validUntil = evidence.ValidUntil
	}
	if !core.scope.Clock.Now().Before(admission.validUntil) {
		return sso.ErrForbidden
	}
	return ctx.Err()
}

func (p *directorySyncChild) adoptDiscoveredWithdrawal(ctx context.Context) error {
	tx, err := p.service.pool.Raw().Begin(ctx)
	if err != nil {
		return providerError(ctx, err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), p.service.scope.MaximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if err := authoritypg.RequireAuthority(ctx, tx, p.admission.scope, p.admission.epoch, p.service.scope.MaximumDuration); err != nil {
		return sso.ErrForbidden
	}
	var provider string
	if err := tx.QueryRow(ctx, directoryStartLockProviderSQL, p.providerLockArgs()...).Scan(&provider); err != nil || provider != string(p.batch.ProviderID) {
		return sso.ErrForbidden
	}
	args := append(p.generationArgs(), p.pendingOriginal, p.admission.validUntil)
	tag, err := tx.Exec(ctx, directoryAdoptDiscoveredWithdrawalSQL, args...)
	if err != nil || tag.RowsAffected() != 1 || !p.mayDisclose() {
		return sso.ErrDirectoryReconciliation
	}
	if err := tx.Commit(ctx); err != nil {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}

// Only ApplyDiscoveredWithdrawal sets the private resumer flag. Its request has
// just been authenticated by ResumeGeneration's existing envelope/AAD owner.
// Re-read the immutable ciphertext so Work can require this exact original.
func (s *DirectoryMixedSyncService) readDiscoveredWithdrawalOriginal(ctx context.Context, base *directorySyncChild) ([]byte, error) {
	var commitment, wire []byte
	err := s.core.pool.Raw().QueryRow(ctx, directoryReadRetainedMixedBatchSQL, base.generationArgs()[:9]...).Scan(&commitment, &wire)
	if err != nil || !bytes.Equal(commitment, base.commitment[:]) || len(wire) == 0 {
		clear(wire)
		return nil, sso.ErrForbidden
	}
	return wire, nil
}

func (p *directorySyncChild) requireDiscoveredWithdrawalContinuation(ctx context.Context, work directoryWorkQuery) error {
	args := append(p.generationArgs(), p.pendingOriginal)
	rows, err := work.Query(ctx, directoryContinueDiscoveredWithdrawalSQL, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var same bool
	if !rows.Next() || rows.Scan(&same) != nil || !same || rows.Next() || rows.Err() != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// The caller has just received authoritative, currently authorized Absence for
// this exact child from the native coordinator. Empty receipts alone are never
// sufficient: an unknown or started original must retain its pending custody.
func (p *directorySyncChild) settleUnstartedDiscoveredWithdrawal(ctx context.Context) error {
	if p.generation.State != DirectorySyncCanceling || p.user == nil || p.operation() != sso.DirectoryUserDeprovisionOperation() ||
		len(p.batch.Deltas) != 1 || len(p.pendingOriginal) == 0 || !p.mayDisclose() {
		return sso.ErrDirectoryReconciliation
	}
	original, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(original) != 16 {
		return sso.ErrDirectoryReconciliation
	}
	args := append(p.generationArgs(), p.admission.validUntil, p.pendingOriginal, original)
	return p.settleGeneration(ctx, directoryStopUnstartedDiscoveredWithdrawalSQL, args, p.batch.PredecessorCheckpoint, DirectorySyncCanceled)
}

// The existing four-axis open-generation uniqueness bounds discovery, not the
// size of historical generations. No absence or complete page authorizes work.
const directoryReadDiscoveredWithdrawalGenerationSQL = `SELECT generation_id FROM sso_providers.directory_sync_generations
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND state IN ('running','reconciling','canceling') LIMIT 1`

const directoryAdoptDiscoveredWithdrawalSQL = directoryHoldRetainedMixedBatchSQL + ` AND clock_timestamp()<$12`

const directoryContinueDiscoveredWithdrawalSQL = `SELECT true FROM sso_providers.directory_sync_generations
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND pending_batch=$10 AND pending_original=$11
 AND state='reconciling' FOR UPDATE`

// A global claim of any class invalidates the preceding Absence observation.
// The claim lookup is one unique original-ID probe; no receipt is synthesized.
const directoryStopUnstartedDiscoveredWithdrawalSQL = directoryStopGroupBatchSQL + ` AND pending_original=$12
 AND NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims k WHERE k.command_id=$13)`
