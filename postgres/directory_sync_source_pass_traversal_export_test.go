//go:build integration

package postgres

import (
	"context"
	"time"

	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

type DirectorySourcePassTraversalStateForTest struct {
	ConnectionVersion, Epoch uint64
	ValidUntil               time.Time
	Phase                    string
	Cursor, Terminal         []byte
}

func (s DirectorySourcePassTraversalStateForTest) native() directorySourcePassFrontier {
	return directorySourcePassFrontier{connectionVersion: s.ConnectionVersion, epoch: s.Epoch, validUntil: s.ValidUntil,
		phase: directorySourcePassPhase(s.Phase), cursor: s.Cursor, terminal: s.Terminal}
}

func directorySourcePassTraversalStateForTest(s directorySourcePassFrontier) DirectorySourcePassTraversalStateForTest {
	return DirectorySourcePassTraversalStateForTest{ConnectionVersion: s.connectionVersion, Epoch: s.epoch, ValidUntil: s.validUntil,
		Phase: string(s.phase), Cursor: s.cursor, Terminal: s.terminal}
}

func DirectorySourcePassUsersSuccessorForTest(ctx context.Context, source *scimpostgres.GroupsService, scope scim.Scope,
	generation DirectorySyncGeneration, before DirectorySourcePassTraversalStateForTest, page scimpostgres.DirectoryUserInventoryPage) (DirectorySourcePassTraversalStateForTest, error) {
	next, err := directorySourcePassUsersSuccessor(ctx, source, directorySourcePassGeneration{scope: scope, generation: generation}, before.native(), page)
	return directorySourcePassTraversalStateForTest(next), err
}

func DirectorySourcePassContinueUsersForTest(ctx context.Context, source *scimpostgres.GroupsService, scope scim.Scope,
	generation DirectorySyncGeneration, before DirectorySourcePassTraversalStateForTest, budget scim.SnapshotBudget) (scimpostgres.DirectoryUserInventoryPage, error) {
	return continueDirectorySourcePassUsers(ctx, source, directorySourcePassGeneration{scope: scope, generation: generation}, before.native(), budget)
}

func DirectorySourcePassGroupsForTest(ctx context.Context, source *scimpostgres.GroupsService, scope scim.Scope,
	generation DirectorySyncGeneration, before DirectorySourcePassTraversalStateForTest, budget scim.SnapshotBudget) (scimpostgres.DirectoryGroupInventoryPage, DirectorySourcePassTraversalStateForTest, error) {
	page, next, err := readDirectorySourcePassGroups(ctx, source, directorySourcePassGeneration{scope: scope, generation: generation}, before.native(), budget)
	return page, directorySourcePassTraversalStateForTest(next), err
}
