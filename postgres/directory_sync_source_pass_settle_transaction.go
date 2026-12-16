package postgres

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

func directorySourcePassHoldVersionHasHeadroom(version uint64) bool {
	// Legacy batches reserve two increments. A selected page needs a third
	// increment for its frontier CAS after native settlement in the same tx.
	return version > 0 && version <= math.MaxUint64-3
}

// advanceDirectorySourcePassSettledPage participates in the existing original
// settlement transaction, after its checkpoint/pending-original update. It
// neither opens nor commits a transaction. The caller must propagate every
// error so both updates roll back, and must retain existing source, actor and
// provider authorization/locking. Only a proposal restored from the selected
// original's authenticated custody belongs here; reads alone cannot select it.
//
// key identifies the exact native settled checkpoint/version. Already installed
// exact successors are no-ops, including retry after an ambiguous commit. This
// proves structural progress only, never inventory completeness or permission.
func advanceDirectorySourcePassSettledPage(ctx context.Context, tx pgx.Tx, key directorySourcePassGeneration,
	batch sso.DirectoryDeltaBatch, result sso.DirectoryApplyResult, proposal directorySourcePassSettlementProposal) (bool, error) {
	if ctx == nil || tx == nil || !directorySourcePassSettledResultMatches(key, batch, result) {
		return false, sso.ErrDirectoryReconciliation
	}
	stored, err := readDirectorySourcePassSettledFrontier(ctx, tx, key)
	if errors.Is(err, pgx.ErrNoRows) && key.generation.Version < math.MaxUint64 {
		replay := key
		replay.generation.Version++
		stored, err = readDirectorySourcePassSettledFrontier(ctx, tx, replay)
		if err != nil {
			return false, sso.ErrDirectoryReconciliation
		}
		if directorySourcePassInstalledSuccessor(stored, proposal) {
			return false, nil
		}
		return false, sso.ErrDirectoryReconciliation
	}
	if err != nil {
		return false, err
	}
	if directorySourcePassInstalledSuccessor(stored, proposal) {
		return false, nil
	}
	if key.generation.Version == math.MaxUint64 || stored.connectionVersion != proposal.connectionVersion || stored.epoch != proposal.epoch ||
		!stored.validUntil.Equal(proposal.validUntil) || stored.phase != proposal.predecessorPhase ||
		directorySourcePassPayloadCommitment(stored.cursor) != proposal.predecessorCursor ||
		directorySourcePassPayloadCommitment(stored.terminal) != proposal.predecessorTerminal {
		return false, sso.ErrDirectoryReconciliation
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return false, err
	}
	next := directorySourcePassFrontier{connectionVersion: stored.connectionVersion, epoch: stored.epoch, validUntil: stored.validUntil,
		phase: proposal.successorPhase, cursor: proposal.cursor, terminal: proposal.terminal}
	if !validDirectorySourcePassAdvance(&stored, next, now) {
		return false, sso.ErrDirectoryReconciliation
	}
	args := append(key.arguments(), strconv.FormatUint(stored.connectionVersion, 10), strconv.FormatUint(stored.epoch, 10),
		stored.validUntil, string(next.phase), next.cursor, string(stored.phase), stored.cursor, next.terminal, stored.terminal)
	tag, err := tx.Exec(ctx, directorySourcePassAdvanceSQL, args...)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != 1 {
		return false, sso.ErrDirectoryReconciliation
	}
	return true, nil
}

func directorySourcePassSettledResultMatches(key directorySourcePassGeneration, batch sso.DirectoryDeltaBatch, result sso.DirectoryApplyResult) bool {
	g, scope := key.generation, key.scope
	if g.Version == 0 || g.ProviderVersion == 0 || g.State != DirectorySyncRunning || g.Mode != DirectorySyncApply ||
		scope.TenantID != batch.TenantID || scope.OrganizationID != batch.OrganizationID || scope.ProviderID != string(batch.ProviderID) ||
		scope.ConnectionID != batch.ConnectionID || g.Number != batch.Generation || g.MappingVersion != batch.MappingVersion || g.Provider != batch.ProviderID {
		return false
	}
	if _, err := identity.ParseCommandID(string(g.ID)); err != nil {
		return false
	}
	next, err := result.NextCheckpoint(batch)
	if err != nil || next != g.Checkpoint {
		return false
	}
	// A nonzero checkpoint also permits structurally terminal NotCommitted
	// receipts in legacy reconciliation. Page progress requires all effects.
	for _, receipt := range result.ChildOutcomes {
		if receipt.Outcome != identity.CommitOutcomeCommitted {
			return false
		}
	}
	return true
}

func readDirectorySourcePassSettledFrontier(ctx context.Context, tx pgx.Tx, key directorySourcePassGeneration) (directorySourcePassFrontier, error) {
	var zero directorySourcePassFrontier
	var connection, epoch, phase *string
	var deadline *time.Time
	var cursor, terminal []byte
	if err := tx.QueryRow(ctx, directorySourcePassReadSQL, key.arguments()...).Scan(&connection, &epoch, &deadline, &phase, &cursor, &terminal); err != nil {
		return zero, err
	}
	if connection == nil || epoch == nil || phase == nil || deadline == nil {
		return zero, sso.ErrDirectoryReconciliation
	}
	frontier := directorySourcePassFrontier{phase: directorySourcePassPhase(*phase), validUntil: *deadline, cursor: cursor, terminal: terminal}
	var err error
	frontier.connectionVersion, err = strconv.ParseUint(*connection, 10, 64)
	if err != nil || frontier.connectionVersion == 0 {
		return zero, sso.ErrDirectoryReconciliation
	}
	frontier.epoch, err = strconv.ParseUint(*epoch, 10, 64)
	if err != nil || frontier.epoch == 0 {
		return zero, sso.ErrDirectoryReconciliation
	}
	return frontier, nil
}

func directorySourcePassInstalledSuccessor(stored directorySourcePassFrontier, proposal directorySourcePassSettlementProposal) bool {
	return stored.connectionVersion == proposal.connectionVersion && stored.epoch == proposal.epoch && stored.validUntil.Equal(proposal.validUntil) &&
		stored.phase == proposal.successorPhase && bytes.Equal(stored.cursor, proposal.cursor) && bytes.Equal(stored.terminal, proposal.terminal)
}
