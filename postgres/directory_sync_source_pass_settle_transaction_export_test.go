//go:build integration

package postgres

import (
	"context"

	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// Test-only adapter to the private transaction participant. Real native pages
// supply these projections; production passes its decoded original proposal.
// This adapter is not a producer entry point or an authorization operation.
func AdvanceDirectorySourcePassSettledPageForTest(ctx context.Context, tx pgx.Tx, scope scim.Scope,
	settled DirectorySyncGeneration, batch sso.DirectoryDeltaBatch, result sso.DirectoryApplyResult,
	before, next DirectorySourcePassTraversalStateForTest) (bool, error) {
	proposal := directorySourcePassSettlementProposal{connectionVersion: before.ConnectionVersion, epoch: before.Epoch,
		validUntil: before.ValidUntil, predecessorPhase: directorySourcePassPhase(before.Phase),
		predecessorCursor: directorySourcePassPayloadCommitment(before.Cursor), predecessorTerminal: directorySourcePassPayloadCommitment(before.Terminal),
		successorPhase: directorySourcePassPhase(next.Phase), cursor: next.Cursor, terminal: next.Terminal}
	return advanceDirectorySourcePassSettledPage(ctx, tx, directorySourcePassGeneration{scope: scope, generation: settled}, batch, result, proposal)
}
