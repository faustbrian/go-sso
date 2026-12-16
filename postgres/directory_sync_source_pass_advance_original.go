package postgres

import (
	"context"

	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func directorySourcePassOriginalBatch(key directorySourcePassGeneration) sso.DirectoryDeltaBatch {
	g, scope := key.generation, key.scope
	return sso.DirectoryDeltaBatch{
		TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: g.Provider,
		ConnectionID: scope.ConnectionID, Generation: g.Number, MappingVersion: g.MappingVersion,
		PredecessorCheckpoint: g.Checkpoint,
	}
}

// Seal a candidate before any child can reserve a command that commits to its
// randomized ciphertext. Only the exact generation's durable winner can later
// be used for child work; this preparation has no domain effects itself.
func (s *DirectoryMixedSyncService) prepareSourcePassAdvanceOriginal(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, selection directorySourcePassPageSelection,
	next directorySourcePassFrontier, effects []sso.DirectoryDelta) (*directorySyncChild, error) {
	if s == nil || s.core == nil || s.custody == nil || ctx == nil || len(effects) == 0 || attempt.ordinal != 0 ||
		selection.key.generation.State != DirectorySyncRunning ||
		!validDirectorySourcePassAdvance(&selection.before, next, s.core.scope.Clock.Now()) {
		return nil, sso.ErrDirectoryReconciliation
	}
	batch := directorySourcePassOriginalBatch(selection.key)
	batch.Deltas = effects
	mapped, err := s.mapping.MapDirectoryMixedDelta(batch)
	if err != nil || len(mapped.Children) != len(effects) {
		return nil, sso.ErrDirectoryReconciliation
	}
	admission, _, err := s.core.sourcePassOriginalAdmission(ctx, attempt, selection, mapped.Source)
	if err != nil {
		return nil, err
	}
	g, before := selection.key.generation, selection.before
	proposal := directorySourcePassSettlementProposal{connectionVersion: next.connectionVersion, epoch: next.epoch, validUntil: next.validUntil,
		predecessorPhase: before.phase, predecessorCursor: directorySourcePassPayloadCommitment(before.cursor),
		predecessorTerminal: directorySourcePassPayloadCommitment(before.terminal), successorPhase: next.phase, cursor: next.cursor, terminal: next.terminal}
	resolved := directoryGroupResolution{stored: storedDirectoryGeneration{current: g}, admission: admission}
	base, err := s.core.prepareProfileBatch(ctx, g.ID, mapped.Source, &resolved, len(mapped.Children) == 1, func(commitment [32]byte) [32]byte {
		return s.mixedBatchCommitment(commitment, mapped.Children, &proposal)
	})
	if err != nil {
		return nil, err
	}
	request := DirectoryMixedApplyRequest{GenerationID: g.ID, ProviderID: g.Provider, MappingVersion: g.MappingVersion,
		PredecessorCheckpoint: g.Checkpoint, Deltas: mapped.Source.Deltas}
	bounded, cancel := context.WithDeadline(ctx, admission.validUntil)
	defer cancel()
	base.pendingOriginal, err = s.custody.sealSelectedPage(bounded, base, request, proposal, before.validUntil)
	if err != nil {
		return nil, err
	}
	return base, nil
}

// Reopen the predecessor's native authority, not the proposed successor or
// current SCIM credentials. Advance and mixed-child authorization are separate
// policy actions; they must agree on actor, epoch and the shorter deadline.
func (s *DirectoryGroupSyncService) sourcePassOriginalAdmission(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, selection directorySourcePassPageSelection,
	batch sso.DirectoryDeltaBatch) (directoryEdgeAdmission, scimpostgres.DirectorySourcePassAdvanceCustody, error) {
	var zero directoryEdgeAdmission
	var noCustody scimpostgres.DirectorySourcePassAdvanceCustody
	if s == nil || s.config.Source == nil || ctx == nil || selection.key.scope != attempt.scope ||
		!validDirectorySourcePassFrontier(selection.before, s.scope.Clock.Now()) {
		return zero, noCustody, sso.ErrForbidden
	}
	before := selection.before
	var kind scimpostgres.DirectorySourcePassCursorKind
	var sealed []byte
	switch before.phase.nativeLane() {
	case directorySourcePassUsersStart:
		kind, sealed = scimpostgres.DirectorySourcePassUserStart, before.cursor
	case directorySourcePassUsers:
		kind, sealed = scimpostgres.DirectorySourcePassUserCursor, before.cursor
	case directorySourcePassGroupsStart, directorySourcePassRetainedGroupsStart, directorySourcePassRetainedGroups:
		kind, sealed = scimpostgres.DirectorySourcePassUserTerminal, before.terminal
	case directorySourcePassGroups:
		kind, sealed = scimpostgres.DirectorySourcePassGroupCursor, before.cursor
	default:
		return zero, noCustody, sso.ErrDirectoryReconciliation
	}
	ctx, cancel := context.WithDeadline(ctx, before.validUntil)
	defer cancel()
	custody, err := s.config.Source.PrepareDirectorySourcePassAdvanceCustody(ctx, kind, sealed)
	if err != nil {
		return zero, noCustody, providerError(ctx, err)
	}
	epoch := scimpostgres.DirectorySourceEpoch{Scope: selection.key.scope,
		ConnectionVersion: before.connectionVersion, Revision: before.epoch}
	original, err := s.config.Source.RestoreDirectorySourcePassChildObservation(ctx, custody, epoch)
	if err != nil {
		return zero, noCustody, providerError(ctx, err)
	}
	admission, err := s.authorizeBatchAgainstSource(ctx, selection.key.generation.ID, batch, original)
	if err != nil {
		return zero, noCustody, err
	}
	if admission.scope != attempt.admission.scope || admission.epoch != attempt.admission.epoch ||
		admission.bindings.ActorID != attempt.binding.ActorID || admission.bindings.Scope != selection.key.scope ||
		admission.bindings.ConnectionVersion != before.connectionVersion || before.validUntil.After(admission.bindings.ValidUntil) {
		return zero, noCustody, sso.ErrForbidden
	}
	if attempt.admission.validUntil.Before(admission.validUntil) {
		admission.validUntil = attempt.admission.validUntil
	}
	if before.validUntil.Before(admission.validUntil) {
		admission.validUntil = before.validUntil
	}
	if !s.scope.Clock.Now().Before(admission.validUntil) {
		return zero, noCustody, sso.ErrForbidden
	}
	return admission, custody, nil
}

// The held marker and original wire are authoritative only together with the
// exact original stored predecessor and freshly fenced permissions. Never
// reselect a page to recover pending effects.
func (s *DirectoryMixedSyncService) openHeldSourcePassAdvance(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, selection directorySourcePassPageSelection, expectedVersion uint64) (*directorySyncChild,
	[]scimorganization.DirectoryMixedIntent, directorySourcePassFrontier, error) {
	var zero directorySourcePassFrontier
	g, before := selection.key.generation, selection.before
	prepared := selection.prepared && attempt.ordinal == 0 && g.State == DirectorySyncRunning && expectedVersion == g.Version
	held := !selection.prepared && g.State == DirectorySyncReconciling && g.Version >= 2 && g.Version-1 == expectedVersion
	canceling := !selection.prepared && attempt.ordinal == 0 && g.State == DirectorySyncCanceling && g.Version >= 3 && g.Version-2 == expectedVersion
	if s == nil || s.core == nil || s.custody == nil || !prepared && !held && !canceling ||
		selection.heldCommitment == ([32]byte{}) || len(selection.heldCiphertext) == 0 {
		return nil, nil, zero, sso.ErrDirectoryReconciliation
	}
	batch := directorySourcePassOriginalBatch(selection.key)
	admission, custody, err := s.core.sourcePassOriginalAdmission(ctx, attempt, selection, batch)
	if err != nil {
		return nil, nil, zero, err
	}
	base := directorySyncChild{service: s.core, generation: g, batch: batch, admission: admission, commitment: selection.heldCommitment}
	original, proposal, err := s.custody.openSelectedPage(ctx, &base, before.validUntil, selection.heldCiphertext)
	if err != nil {
		return nil, nil, zero, err
	}
	keep := false
	defer func() {
		if !keep {
			clear(proposal.cursor)
			clear(proposal.terminal)
		}
	}()
	next := directorySourcePassFrontier{connectionVersion: proposal.connectionVersion, epoch: proposal.epoch,
		validUntil: proposal.validUntil, phase: proposal.successorPhase, cursor: proposal.cursor, terminal: proposal.terminal}
	if proposal.predecessorPhase != before.phase || proposal.predecessorCursor != directorySourcePassPayloadCommitment(before.cursor) ||
		proposal.predecessorTerminal != directorySourcePassPayloadCommitment(before.terminal) ||
		!validDirectorySourcePassAdvance(&before, next, s.core.scope.Clock.Now()) {
		return nil, nil, zero, sso.ErrForbidden
	}
	batch.Deltas = original.Deltas
	mapped, err := s.mapping.MapDirectoryMixedDelta(batch)
	if err != nil || len(mapped.Children) == 0 || len(mapped.Children) != len(batch.Deltas) {
		return nil, nil, zero, sso.ErrDirectoryReconciliation
	}
	resolved := directoryGroupResolution{stored: storedDirectoryGeneration{current: g}, admission: admission}
	selected, err := s.core.prepareProfileBatch(ctx, g.ID, mapped.Source, &resolved, len(mapped.Children) == 1, func(commitment [32]byte) [32]byte {
		return s.mixedBatchCommitment(commitment, mapped.Children, &proposal)
	})
	if err != nil {
		return nil, nil, zero, err
	}
	if selected.commitment != selection.heldCommitment {
		return nil, nil, zero, sso.ErrForbidden
	}
	selected.pendingOriginal = selection.heldCiphertext
	selected.sourcePassHold = &directorySourcePassChildHold{originalVersion: expectedVersion, before: before, custody: custody}
	keep = true
	return selected, mapped.Children, next, nil
}
