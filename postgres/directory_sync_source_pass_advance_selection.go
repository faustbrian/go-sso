package postgres

import (
	"context"

	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// Select against the retained predecessor only. Neither exhaustion nor an
// empty delta list alone is proof that a page had no effects: each selected
// native lane owns complete mapping before a zero-effect phase may run.
func (s *DirectoryMixedSyncService) selectSourcePassAdvance(ctx context.Context,
	selection directorySourcePassPageSelection, request DirectorySourcePassAdvanceRequest, attempt *directorySourcePassAdvanceAttempt) (directorySourcePassFrontier, []sso.DirectoryDelta, error) {
	var zero directorySourcePassFrontier
	if s == nil || s.core == nil || s.core.config.Source == nil || ctx == nil ||
		selection.key.generation.State != DirectorySyncRunning || !validDirectorySourcePassFrontier(selection.before, s.core.scope.Clock.Now()) {
		return zero, nil, sso.ErrDirectoryReconciliation
	}
	source, key, before := s.core.config.Source, selection.key, selection.before
	ctx, cancel := context.WithDeadline(ctx, before.validUntil)
	defer cancel()
	switch before.phase.nativeLane() {
	case directorySourcePassUsersStart, directorySourcePassUsers:
		readPage := func(ctx context.Context) (scimpostgres.DirectoryUserInventoryPage, error) {
			if before.phase.nativeLane() == directorySourcePassUsersStart {
				return source.ReadSealedDirectoryUserInventoryStart(ctx, before.cursor, request.UserBudget)
			}
			return continueDirectorySourcePassUsers(ctx, source, key, before, request.UserBudget)
		}
		page, err := readPage(ctx)
		if err != nil {
			return zero, nil, providerError(ctx, err)
		}
		if !directorySourcePassPageEpoch(key, before, page.Epoch) {
			return zero, nil, sso.ErrDirectoryReconciliation
		}
		deltas, err := s.selectDirectorySourcePassUserEffects(ctx, key, before, page, request.UserBudget, readPage)
		if err != nil {
			return zero, nil, err
		}
		next, err := directorySourcePassUsersSuccessor(ctx, source, key, before, page)
		if err != nil {
			return zero, nil, providerError(ctx, err)
		}
		return next, deltas, nil
	case directorySourcePassGroupsStart, directorySourcePassGroups:
		page, reads, next, err := readDirectorySourcePassGroupsWithPreviewReads(ctx, source, key, before, request.GroupBudget)
		if err != nil {
			return zero, nil, providerError(ctx, err)
		}
		budget := DirectoryGroupInventoryDriftPageBudget{
			UserBudget: request.UserBudget, GroupBudget: request.GroupBudget, MaximumEdges: request.MaximumEdges,
		}
		deltas, err := s.selectDirectorySourcePassGroupEffects(ctx, key, before, page, reads, budget)
		if err != nil {
			clear(next.cursor)
			return zero, nil, err
		}
		return next, deltas, nil
	case directorySourcePassRetainedGroupsStart, directorySourcePassRetainedGroups:
		return s.selectDirectorySourcePassRetainedGroupEffects(ctx, selection, request, attempt)
	default:
		return zero, nil, sso.ErrDirectoryReconciliation
	}
}
