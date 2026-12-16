package postgres

import (
	"context"
	"errors"

	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Inspect the exact canceling predecessor before ordinary mixed recovery can
// observe fresh source state. The query contains only bounded, private custody;
// opening it and returning receipts both require current, scoped authority.
func (s *DirectoryMixedSyncService) resumeCanceledSourcePass(ctx context.Context,
	generation DirectorySyncGeneration) (sso.DirectoryApplyResult, bool, error) {
	var zero sso.DirectoryApplyResult
	core := s.core
	scope := scim.Scope{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID,
		ProviderID: string(generation.Provider), ConnectionID: core.scope.ConnectionID}
	key := directorySourcePassGeneration{scope: scope, generation: generation}
	selection, err := core.readSourcePassPage(ctx, key, directoryInspectCanceledSourcePassPageSQL)
	var native *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &native) && native.Code == "42703" {
		// 42703 is an undefined column on a pre-source-pass schema. The old
		// path still strictly decodes v1; it can never execute a selected original.
		return zero, false, nil
	}
	if err != nil {
		return zero, true, providerError(ctx, err)
	}
	defer clear(selection.heldCiphertext)
	defer clear(selection.before.cursor)
	defer clear(selection.before.terminal)
	s, err = s.sourcePassSelectedProfile(selection.before.phase)
	if err != nil {
		return zero, true, err
	}
	core = s.core
	if generation.Version < 3 {
		return zero, true, sso.ErrForbidden
	}
	// The hold and exact cancellation each advance the original version once.
	originalVersion := generation.Version - 2
	attempt, err := core.authorizeOriginalSourcePassAdvance(ctx, generation.ID, generation.Provider, originalVersion)
	if err != nil {
		return zero, true, err
	}
	result, err := s.reconcileCanceledSourcePass(ctx, attempt, selection, originalVersion)
	return result, true, err
}

func (s *DirectoryMixedSyncService) reconcileCanceledSourcePass(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, selection directorySourcePassPageSelection,
	originalVersion uint64) (sso.DirectoryApplyResult, error) {
	var zero sso.DirectoryApplyResult
	if selection.key.generation.State != DirectorySyncCanceling {
		return zero, sso.ErrDirectoryReconciliation
	}
	base, children, proposed, err := s.openHeldSourcePassAdvance(ctx, attempt, selection, originalVersion)
	if err != nil {
		return zero, err
	}
	defer clear(proposed.cursor)
	defer clear(proposed.terminal)
	ctx, cancel := context.WithDeadline(ctx, base.admission.validUntil)
	defer cancel()
	epoch := scimpostgres.DirectorySourceEpoch{Scope: selection.key.scope,
		ConnectionVersion: selection.before.connectionVersion, Revision: selection.before.epoch}
	// With a Canceling predecessor, the existing child owner can only recover
	// journal outcomes; absence cannot start a child or take over a reservation.
	receipts, stopped, _, executionErr := s.executeSourcePassChildren(ctx, base, children, base.sourcePassHold.custody, epoch)
	var result sso.DirectoryApplyResult
	var completed *sso.DirectoryApplyResult
	switch {
	case stopped && errors.Is(executionErr, sso.ErrDirectoryReconciliation):
		result, err = sso.NewDirectoryReconciliationResult(base.batch, receipts)
	case executionErr != nil:
		return zero, executionErr
	case len(receipts) == len(base.batch.Deltas):
		result, err = sso.NewDirectoryApplyResult(base.batch, receipts)
		completed = &result
	default:
		return zero, sso.ErrDirectoryReconciliation
	}
	if err != nil {
		return zero, sso.ErrDirectoryReconciliation
	}
	if !base.mayDisclose() {
		return zero, sso.ErrForbidden
	}
	original := directorySourcePassAdvanceHeldOriginal{key: selection.key, batch: base.batch,
		commitment: selection.heldCommitment, ciphertext: selection.heldCiphertext, before: selection.before}
	if _, err := base.settleSelectedSourcePassCanceled(ctx, original, completed); err != nil {
		return zero, err
	}
	if !base.mayDisclose() {
		return zero, sso.ErrForbidden
	}
	return result, executionErr
}
