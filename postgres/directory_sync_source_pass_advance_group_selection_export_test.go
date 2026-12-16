//go:build integration

package postgres

import (
	"context"

	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func DirectorySourcePassGroupSelectionForTest(ctx context.Context, worker *DirectoryMixedSyncService, generation DirectorySyncGeneration, bindings scimpostgres.DirectorySourceBindings, retained []byte, page scimpostgres.DirectoryGroupInventoryPage, reads scimpostgres.DirectoryGroupPreviewReadLens, budget DirectoryGroupInventoryDriftPageBudget) ([]sso.DirectoryDelta, error) {
	key := directorySourcePassGeneration{scope: bindings.Scope, generation: generation}
	before := directorySourcePassFrontier{connectionVersion: bindings.ConnectionVersion, epoch: page.Epoch.Revision, validUntil: bindings.ValidUntil,
		phase: directorySourcePassGroupsStart, terminal: retained}
	return worker.selectDirectorySourcePassGroupEffects(ctx, key, before, page, reads, budget)
}
