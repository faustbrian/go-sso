package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

// A proposal is not permission to advance storage. The existing original-child
// owner must reconcile every effect from the page before passing the successor
// to advanceDirectorySourcePassFrontier in its exact settled generation Work.
// Neither these read-only helpers nor a native Complete page prove settlement.
func directorySourcePassUsersSuccessor(ctx context.Context, source *scimpostgres.GroupsService, key directorySourcePassGeneration,
	before directorySourcePassFrontier, page scimpostgres.DirectoryUserInventoryPage) (directorySourcePassFrontier, error) {
	var zero directorySourcePassFrontier
	if source == nil || ctx == nil || before.phase.nativeLane() != directorySourcePassUsersStart && before.phase.nativeLane() != directorySourcePassUsers ||
		!validDirectorySourcePassFrontier(before, time.Now()) || !directorySourcePassPageEpoch(key, before, page.Epoch) {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithDeadline(ctx, before.validUntil)
	defer cancel()
	next := before
	var err error
	if page.Complete {
		next.terminal, err = source.SealDirectoryUserInventoryTerminal(ctx, page.Terminal)
		next.phase, next.cursor = directorySourcePassNextLane(before.phase, directorySourcePassGroupsStart), nil
	} else {
		next.phase = directorySourcePassNextLane(before.phase, directorySourcePassUsers)
		next.cursor, err = source.SealDirectoryUserInventoryPageCursor(ctx, page.Next)
	}
	if err != nil {
		return zero, err
	}
	if !validDirectorySourcePassAdvance(&before, next, time.Now()) {
		clear(next.cursor)
		clear(next.terminal)
		return zero, identity.ForbiddenError{}
	}
	return next, nil
}

func continueDirectorySourcePassUsers(ctx context.Context, source *scimpostgres.GroupsService, key directorySourcePassGeneration,
	frontier directorySourcePassFrontier, budget scim.SnapshotBudget) (scimpostgres.DirectoryUserInventoryPage, error) {
	var zero scimpostgres.DirectoryUserInventoryPage
	if source == nil || ctx == nil || frontier.phase.nativeLane() != directorySourcePassUsers || len(frontier.cursor) == 0 ||
		!validDirectorySourcePassFrontier(frontier, time.Now()) {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithDeadline(ctx, frontier.validUntil)
	defer cancel()
	page, err := source.ContinueSealedDirectoryUserInventoryPage(ctx, frontier.cursor, budget)
	if err != nil {
		return zero, err
	}
	if !directorySourcePassPageEpoch(key, frontier, page.Epoch) {
		return zero, identity.ForbiddenError{}
	}
	return page, nil
}

// A persisted groups-start terminal always selects the first Groups page again.
// The terminal is never overwritten by the successor: a crash before settled
// CAS repeats the same selection, without capturing a fresh source observation.
func readDirectorySourcePassGroups(ctx context.Context, source *scimpostgres.GroupsService, key directorySourcePassGeneration,
	frontier directorySourcePassFrontier, budget scim.SnapshotBudget) (scimpostgres.DirectoryGroupInventoryPage, directorySourcePassFrontier, error) {
	page, _, next, err := readDirectorySourcePassGroupsWithPreviewReads(ctx, source, key, frontier, budget)
	return page, next, err
}

func readDirectorySourcePassGroupsWithPreviewReads(ctx context.Context, source *scimpostgres.GroupsService, key directorySourcePassGeneration,
	frontier directorySourcePassFrontier, budget scim.SnapshotBudget) (scimpostgres.DirectoryGroupInventoryPage,
	directoryGroupInventoryPreviewReads, directorySourcePassFrontier, error) {
	var zeroPage scimpostgres.DirectoryGroupInventoryPage
	var zeroFrontier directorySourcePassFrontier
	if source == nil || ctx == nil || !validDirectorySourcePassFrontier(frontier, time.Now()) ||
		frontier.phase.nativeLane() != directorySourcePassGroupsStart && frontier.phase.nativeLane() != directorySourcePassGroups {
		return zeroPage, nil, zeroFrontier, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithDeadline(ctx, frontier.validUntil)
	defer cancel()
	var page scimpostgres.DirectoryGroupInventoryPage
	var reads scimpostgres.DirectoryGroupPreviewReadLens
	var err error
	if frontier.phase.nativeLane() == directorySourcePassGroupsStart {
		page, reads, err = source.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(ctx, frontier.terminal, budget)
	} else {
		page, reads, err = source.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(ctx, frontier.cursor, budget)
	}
	if err != nil {
		return zeroPage, nil, zeroFrontier, err
	}
	if !directorySourcePassPageEpoch(key, frontier, page.Epoch) {
		return zeroPage, nil, zeroFrontier, identity.ForbiddenError{}
	}
	next := frontier
	if page.Complete {
		next.phase, next.cursor = directorySourcePassNextLane(frontier.phase, directorySourcePassInventoryExhausted), nil
	} else {
		next.phase = directorySourcePassNextLane(frontier.phase, directorySourcePassGroups)
		next.cursor, err = source.SealDirectoryGroupInventoryPageCursor(ctx, page.Next)
		if err != nil {
			return zeroPage, nil, zeroFrontier, err
		}
	}
	if !validDirectorySourcePassAdvance(&frontier, next, time.Now()) {
		clear(next.cursor)
		return zeroPage, nil, zeroFrontier, identity.ForbiddenError{}
	}
	return page, reads, next, nil
}

func directorySourcePassPageEpoch(key directorySourcePassGeneration, frontier directorySourcePassFrontier, epoch scimpostgres.DirectorySourceEpoch) bool {
	return key.scope.ProviderID == string(key.generation.Provider) && epoch.Scope == key.scope &&
		epoch.ConnectionVersion == frontier.connectionVersion && epoch.Revision == frontier.epoch && epoch.Revision != 0
}
