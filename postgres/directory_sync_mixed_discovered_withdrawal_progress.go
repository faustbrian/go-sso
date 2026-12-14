package postgres

import (
	"context"
	"slices"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// ApplyDiscoveredWithdrawalPages adopts at most one explicitly withdrawn,
// exactly mapped User using native User pages instead of a whole inventory.
// Install SCIM's existing DirectorySourceEpochMigrationSource first. Budget
// bounds each page and maximumPages must be positive. At most maximumPages
// distinct pages and one selected-page reread share the original source epoch,
// admission deadline and the service's single MaximumDuration bound.
//
// A retained original is recovered before paging, using the existing generation
// and child custody. Only a new selection traverses pages; no cursor is stored,
// returned, renewed or used as mutation authority. After exact-page, attribution
// and policy rechecks, the existing owner seals and adopts the exact child before
// effects. Retry with only the same configured provider to recover an interrupted
// original, even when the new page limit would not reach its source resource.
//
// No eligible candidate, traversal exhaustion or a page/byte limit returns
// ErrDirectoryReconciliation without new adoption. Native authority/read failures
// retain their errors; missing prerequisites fail closed. None establishes
// connection-wide convergence or finishes the generation.
// ApplyDiscoveredWithdrawal keeps its whole-inventory contract unchanged.
func (s *DirectoryMixedSyncService) ApplyDiscoveredWithdrawalPages(ctx context.Context, provider sso.ProviderID,
	budget scim.SnapshotBudget, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	if maximumPages == 0 {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	return s.applyDiscoveredWithdrawal(ctx, provider, budget, func(ctx context.Context, batch sso.DirectoryDeltaBatch,
		resolved directoryGroupResolution, budget scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error) {
		return s.readDiscoveredWithdrawalPages(ctx, batch, resolved, budget, maximumPages)
	})
}

// Both source selections feed the same generation/adoption owner. The recheck
// reads only the exact original selection; none of this detached state confers
// authority outside the current synchronous invocation.
type directoryDiscoveredWithdrawalSelection struct {
	base        *directorySyncChild
	target      organizationpg.DirectoryMembershipSource
	attribution organizationpg.DirectoryMembershipAttribution
	recheck     func(context.Context) error
}

type directoryDiscoveredWithdrawalReader func(context.Context, sso.DirectoryDeltaBatch, directoryGroupResolution,
	scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error)

func (s *DirectoryMixedSyncService) readDiscoveredWithdrawalPages(ctx context.Context, batch sso.DirectoryDeltaBatch,
	resolved directoryGroupResolution, budget scim.SnapshotBudget, maximumPages uint16) (directoryDiscoveredWithdrawalSelection, error) {
	var selection directoryDiscoveredWithdrawalSelection
	var cursor scimpostgres.DirectoryUserInventoryPageCursor
	var epoch scimpostgres.DirectorySourceEpoch
	for range int(maximumPages) {
		originalCursor := cursor
		readPage := func(ctx context.Context) (scimpostgres.DirectoryUserInventoryPage, error) {
			if originalCursor == (scimpostgres.DirectoryUserInventoryPageCursor{}) {
				return s.core.config.Source.ReadDirectoryUserInventoryPage(ctx, resolved.admission.source, budget)
			}
			return s.core.config.Source.ContinueDirectoryUserInventoryPage(ctx, originalCursor, budget)
		}
		page, err := readPage(ctx)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, providerError(ctx, err)
		}
		if epoch != (scimpostgres.DirectorySourceEpoch{}) && page.Epoch != epoch {
			return directoryDiscoveredWithdrawalSelection{}, sso.ErrDirectoryReconciliation
		}
		epoch = page.Epoch
		selection.base, selection.target, selection.attribution, err = s.selectDiscoveredWithdrawalEntries(ctx, batch, resolved, page.Users)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		selection.recheck = func(ctx context.Context) error {
			current, err := readPage(ctx)
			if err != nil {
				return providerError(ctx, err)
			}
			if current.Epoch != page.Epoch || current.Complete != page.Complete || current.Next != page.Next || !slices.Equal(current.Users, page.Users) {
				return sso.ErrDirectoryReconciliation
			}
			return nil
		}
		if selection.base != nil || page.Complete || page.Epoch == (scimpostgres.DirectorySourceEpoch{}) {
			return selection, nil
		}
		if page.Next == (scimpostgres.DirectoryUserInventoryPageCursor{}) {
			return directoryDiscoveredWithdrawalSelection{}, sso.ErrDirectoryReconciliation
		}
		cursor = page.Next
	}
	return selection, nil
}
