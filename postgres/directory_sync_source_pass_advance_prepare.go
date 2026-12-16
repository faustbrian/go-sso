package postgres

import (
	"context"
	"strconv"

	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-sso"
)

// Store only opaque proposal custody. The native child must authenticate and
// fence it again before the transaction that creates the first selected hold.
// generation_id is unique; the remaining predicates bind the original owner,
// predecessor and epoch. No generation/version/checkpoint/counter advances.
const directoryRetainSourcePassProposalSQL = `UPDATE sso_providers.directory_sync_generations
 SET source_pass_prepared_marker=$11,source_pass_prepared_original=$12 WHERE ` + directorySourcePassKeySQL + `
 AND source_pass_pending_page IS NULL AND source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL
 AND source_pass_connection_version=$13::numeric AND source_pass_epoch=$14::numeric AND source_pass_valid_until=$15
 AND clock_timestamp()<$15 AND source_pass_phase=$16
 AND source_pass_cursor IS NOT DISTINCT FROM $17::bytea AND source_pass_terminal IS NOT DISTINCT FROM $18::bytea
 AND clock_timestamp()<$19`

func (s *DirectoryMixedSyncService) beginSelectedSourcePassAdvance(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, selection directorySourcePassPageSelection, next directorySourcePassFrontier,
	effects []sso.DirectoryDelta, expectedVersion uint64) (DirectorySourcePassAdvanceResult, error) {
	var zero DirectorySourcePassAdvanceResult
	base, err := s.prepareSourcePassAdvanceOriginal(ctx, attempt, selection, next, effects)
	if err != nil {
		return zero, err
	}
	defer clear(base.pendingOriginal)
	if err := base.retainSourcePassProposal(ctx, selection); err != nil {
		return zero, err
	}
	// Even the winner reopens the authoritative original. A concurrently
	// installed candidate is not usable through this call's local ciphertext.
	retained, err := s.core.inspectSourcePassAdvance(ctx, attempt, expectedVersion)
	if err != nil {
		return s.reconcileSourcePassAdvanceRace(ctx, attempt, expectedVersion, err)
	}
	defer clear(retained.heldCiphertext)
	if len(retained.heldCiphertext) == 0 {
		return zero, sso.ErrDirectoryReconciliation
	}
	result, err := s.settleHeldSourcePassAdvance(ctx, attempt, retained, expectedVersion)
	if err != nil {
		return s.reconcileSourcePassAdvanceRace(ctx, attempt, expectedVersion, err)
	}
	return result, nil
}

func (p *directorySyncChild) retainSourcePassProposal(ctx context.Context, selection directorySourcePassPageSelection) error {
	if p == nil || p.service == nil || ctx == nil || p.generation != selection.key.generation ||
		p.generation.State != DirectorySyncRunning || !p.mayDisclose() || p.commitment == ([32]byte{}) ||
		len(p.pendingOriginal) == 0 || len(p.pendingOriginal) > directoryMixedOriginalWireMaximum {
		return sso.ErrDirectoryReconciliation
	}
	s, before := p.service, selection.before
	if p.admission.bindings.Scope != selection.key.scope || !validDirectorySourcePassFrontier(before, s.scope.Clock.Now()) {
		return sso.ErrDirectoryReconciliation
	}
	ctx, cancel := context.WithDeadline(ctx, p.admission.validUntil)
	defer cancel()
	tx, err := s.pool.Raw().Begin(ctx)
	if err != nil {
		return sso.ErrDirectoryReconciliation
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), s.scope.MaximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if err := authoritypg.RequireAuthority(ctx, tx, p.admission.scope, p.admission.epoch, s.scope.MaximumDuration); err != nil {
		return sso.ErrDirectoryReconciliation
	}
	var provider string
	if err := tx.QueryRow(ctx, directoryStartLockProviderSQL, p.providerLockArgs()...).Scan(&provider); err != nil || provider != string(p.batch.ProviderID) {
		return sso.ErrDirectoryReconciliation
	}
	args := append(selection.key.arguments(), p.commitment[:], p.pendingOriginal,
		strconv.FormatUint(before.connectionVersion, 10), strconv.FormatUint(before.epoch, 10), before.validUntil,
		string(before.phase), before.cursor, before.terminal, p.admission.validUntil)
	if _, err := tx.Exec(ctx, directoryRetainSourcePassProposalSQL, args...); err != nil || !p.mayDisclose() {
		return sso.ErrDirectoryReconciliation
	}
	if err := tx.Commit(ctx); err != nil {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}
