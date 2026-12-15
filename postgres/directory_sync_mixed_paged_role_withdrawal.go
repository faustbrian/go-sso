package postgres

import (
	"context"
	"slices"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

// Organization caps each page at 128 parents. This finite traversal therefore
// observes at most 16,384 parents before rechecking the one candidate page.
const maximumDirectoryDiscoveredRoleWithdrawalPages = 128

// ApplyPagedDiscoveredRoleWithdrawal finds and withdraws at most one exact
// retained role-backed Group contribution for an explicitly active canonical
// User whose direct SCIM edge is explicitly absent. pageLimit and maximumPages
// are each 1..128; all retained parents count, including legacy and ordinary
// membership history. No resource, delta, command, generation or continuation
// identity is accepted from the caller. Install the retained-role inventory
// prerequisites and mixed custody first.
//
// Both mixed Apply and retained-role inventory inspection authorization are
// required under their earliest original deadline and configured MaximumDuration.
// Pages discover candidates, never absence or mutation authority. Exact current
// provenance, immutable mapping/local-User agreement, active parent and User,
// and absent canonical edge checks are shared with ApplyDiscoveredRoleWithdrawal.
// The candidate page, source states and local projection are rechecked before
// adoption. Its incumbent sealed active-role profile and existing current-source
// and final Work fences own the one effect. Sibling sources, other roles, local
// membership, organization membership and the User are unchanged.
//
// Retry with the same provider to recover any pending sealed original before
// page reads, even with a smaller valid budget. Public ResumeGeneration retains
// that exact original profile. No candidate, exhaustion or changed observations
// return ErrDirectoryReconciliation without new effects or checkpoint progress.
// Each page is an independent current observation: insertions behind the private
// cursor may be missed. Neither success nor exhaustion establishes a cross-page
// snapshot, finishes a generation or proves connection-wide convergence.
func (s *DirectoryMixedSyncService) ApplyPagedDiscoveredRoleWithdrawal(ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	if s == nil || s.core == nil || s.custody == nil || pageLimit == 0 || pageLimit > maximumDirectoryGroupDriftBatch ||
		maximumPages == 0 || maximumPages > maximumDirectoryDiscoveredRoleWithdrawalPages {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	selected, core := *s, *s.core
	selected.core = &core
	selected.activeRoleWithdrawal = true
	core.config.ApplyAuthorization = directoryDiscoveredRoleWithdrawalAuthorization{original: s.core.config.ApplyAuthorization}
	return selected.applyDiscoveredWithdrawal(ctx, provider, scim.SnapshotBudget{Resources: 1, Bytes: 1},
		func(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, _ scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error) {
			return selected.readPagedDiscoveredRoleWithdrawal(ctx, batch, resolved, pageLimit, maximumPages)
		})
}

func (s *DirectoryMixedSyncService) readPagedDiscoveredRoleWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, pageLimit, maximumPages uint16) (directoryDiscoveredWithdrawalSelection, error) {
	core, generation := s.core, resolved.stored.current
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
		ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
		SourceGeneration: generation.ProviderVersion, MappingVersion: batch.MappingVersion}
	var after organizationpg.DirectoryTeamMemberInventoryCursor
	for pageNumber := uint16(0); pageNumber < maximumPages; pageNumber++ {
		pageStart := after
		page, err := core.organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, pageStart, pageLimit)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, providerError(ctx, err)
		}
		parents := make([]organizationpg.DirectoryTeamInventoryEntry, len(page.Entries))
		for i, entry := range page.Entries {
			parents[i] = entry.Parent
		}
		observed, err := s.observeDiscoveredRoleWithdrawalEntries(ctx, batch, resolved, parents)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		selected, err := s.prepareDiscoveredRoleWithdrawal(ctx, batch, resolved, observed)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		if selected.base != nil {
			selected.recheck = func(ctx context.Context) error {
				current, err := core.organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, pageStart, pageLimit)
				if err != nil {
					return providerError(ctx, err)
				}
				if current.More != page.More || current.Next != page.Next || !slices.Equal(current.Entries, page.Entries) {
					return sso.ErrDirectoryReconciliation
				}
				return core.recheckDiscoveredRoleWithdrawalEntries(ctx, resolved, observed)
			}
			return selected, nil
		}
		if !page.More {
			break
		}
		after = page.Next
	}
	return directoryDiscoveredWithdrawalSelection{}, sso.ErrDirectoryReconciliation
}
