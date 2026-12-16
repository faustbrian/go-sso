package postgres

import (
	"bytes"
	"context"

	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// Settle only a held original, including effects recovered from their native
// child owners. The enclosing Advance journal does not prove child effects or
// permission to obtain a different page when the original cannot be reopened.
func (s *DirectoryMixedSyncService) settleHeldSourcePassAdvance(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, selection directorySourcePassPageSelection, expectedVersion uint64) (DirectorySourcePassAdvanceResult, error) {
	var zero DirectorySourcePassAdvanceResult
	base, children, proposed, err := s.openHeldSourcePassAdvance(ctx, attempt, selection, expectedVersion)
	if err != nil {
		return zero, err
	}
	defer clear(proposed.cursor)
	defer clear(proposed.terminal)
	ctx, cancel := context.WithDeadline(ctx, base.admission.validUntil)
	defer cancel()
	epoch := scimpostgres.DirectorySourceEpoch{Scope: selection.key.scope,
		ConnectionVersion: selection.before.connectionVersion, Revision: selection.before.epoch}
	receipts, stopped, ownerChildren, err := s.executeSourcePassChildren(ctx, base, children, base.sourcePassHold.custody, epoch)
	if err != nil {
		return zero, err
	}
	if stopped || len(receipts) != len(base.batch.Deltas) || !base.mayDisclose() {
		return zero, sso.ErrDirectoryReconciliation
	}
	if selection.prepared {
		held, err := s.core.inspectSourcePassAdvance(ctx, attempt, expectedVersion)
		if err != nil {
			return zero, err
		}
		defer clear(held.heldCiphertext)
		if held.prepared || held.key.generation.State != DirectorySyncReconciling ||
			held.heldCommitment != selection.heldCommitment || !bytes.Equal(held.heldCiphertext, selection.heldCiphertext) ||
			directorySourcePassAdvanceFrontierCommitment(held.before) != directorySourcePassAdvanceFrontierCommitment(selection.before) {
			return zero, sso.ErrDirectoryReconciliation
		}
		selection = held
	}
	result, err := sso.NewDirectoryApplyResult(base.batch, receipts)
	if err != nil {
		return zero, sso.ErrDirectoryReconciliation
	}
	next, err := rewrapDirectorySourcePassSuccessor(ctx, s.core.config.Source, selection.before, proposed, ownerChildren)
	if err != nil {
		return zero, err
	}
	defer clear(next.cursor)
	defer clear(next.terminal)
	kind, sealed, err := directorySourcePassSuccessorPurpose(next)
	if err != nil {
		return zero, err
	}
	custody, err := s.core.config.Source.PrepareDirectorySourcePassAdvanceCustody(ctx, kind, sealed)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	original := directorySourcePassAdvanceHeldOriginal{key: selection.key, batch: base.batch,
		commitment: selection.heldCommitment, ciphertext: selection.heldCiphertext, before: selection.before, next: next}
	phase, err := s.core.prepareSelectedEffects(ctx, attempt, original, result, custody)
	if err != nil {
		return zero, err
	}
	return phase.executeSelectedAdvance(ctx, s.core.scope.Clock.Now().UTC())
}
