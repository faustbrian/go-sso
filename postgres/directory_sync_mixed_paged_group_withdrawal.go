package postgres

import (
	"context"
	"crypto/sha256"
	"slices"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

// This operation selects a finite traversal, not an unbounded reconcile loop.
// Together with Organization's 128-parent page ceiling, this caps one call at
// 16,384 parent observations before the candidate's one-page recheck.
const maximumDirectoryDiscoveredGroupWithdrawalPages = 128

// ApplyPagedDiscoveredGroupWithdrawal finds and withdraws at most one exact
// ordinary retained Group contribution under the existing mixed custody owner.
// pageLimit and maximumPages are each 1..128; all parents count, including legacy
// and role-backed history. The traversal and candidate recheck share the original
// mixed Apply and retained-member inspection authorizations' earliest deadline
// and configured MaximumDuration. No caller-supplied Group, User, delta, command,
// generation or continuation is accepted.
//
// Inventory pages supply candidates, never absence or mutation authority. Each
// candidate requires exact current provenance, immutable mapping/local-User link,
// a live local parent, an explicitly active SCIM User and an actual absent direct
// Group edge. Its page, source states and local projection are rechecked before
// adoption. The active-only ordinary SCIM commitment is enforced again under
// locked Apply and final Work. Sibling sources, roles, local team membership,
// organization membership and global Users are not withdrawn.
//
// Retry with the same provider to recover any pending sealed original before
// inventory reads, even with a smaller valid budget. Public ResumeGeneration
// retains the original active-only profile. Exhaustion, no candidate or changed
// observations return ErrDirectoryReconciliation without new effects or progress.
// Pages are contemporary independent observations: insertions behind the private
// cursor may be missed. Neither an exhausted traversal nor success establishes
// a cross-page snapshot, convergence or connection-wide SCIM Apply.
func (s *DirectoryMixedSyncService) ApplyPagedDiscoveredGroupWithdrawal(ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	if s == nil || s.core == nil || s.custody == nil || pageLimit == 0 || pageLimit > maximumDirectoryGroupDriftBatch ||
		maximumPages == 0 || maximumPages > maximumDirectoryDiscoveredGroupWithdrawalPages {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	selected, err := s.WithMemberSourceProvenance()
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	selected.activeGroupWithdrawal = true
	selected.core.config.ApplyAuthorization = directoryDiscoveredGroupWithdrawalAuthorization{original: s.core.config.ApplyAuthorization}
	return selected.applyDiscoveredWithdrawal(ctx, provider, scim.SnapshotBudget{Resources: 1, Bytes: 1},
		func(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, _ scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error) {
			return selected.readPagedDiscoveredGroupWithdrawal(ctx, batch, resolved, pageLimit, maximumPages)
		})
}

func (s *DirectoryMixedSyncService) readPagedDiscoveredGroupWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, pageLimit, maximumPages uint16) (directoryDiscoveredWithdrawalSelection, error) {
	core, generation := s.core, resolved.stored.current
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
		ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
		SourceGeneration: generation.ProviderVersion, MappingVersion: batch.MappingVersion}
	var after organizationpg.DirectoryTeamMemberInventoryCursor
	for pageNumber := uint16(0); pageNumber < maximumPages; pageNumber++ {
		page, err := core.organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, after, pageLimit)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, providerError(ctx, err)
		}
		observed, err := s.observeDiscoveredGroupWithdrawalEntries(ctx, batch, resolved, page.Entries)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		selected, err := s.prepareDiscoveredGroupWithdrawal(ctx, batch, resolved, observed)
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		if selected.base != nil {
			selected.recheck = func(ctx context.Context) error {
				current, err := core.organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, after, pageLimit)
				if err != nil {
					return providerError(ctx, err)
				}
				if current.More != page.More || current.Next != page.Next || !slices.Equal(current.Entries, page.Entries) {
					return sso.ErrDirectoryReconciliation
				}
				return core.recheckDiscoveredGroupWithdrawalEntries(ctx, resolved, observed)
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

func directoryDiscoveredGroupWithdrawalCommitment(original [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("sso/postgres/directory-mixed-active-group-withdrawal/v1\x00"), original[:]...))
}

// Restore selection from the existing authenticated sealed original, not the
// entrypoint used to resume it. Legacy and role originals retain their decoder
// and exact command commitments; no new custody or status authority is created.
func (s *DirectoryMixedSyncService) restoreDiscoveredWithdrawalProfile(batch sso.DirectoryDeltaBatch, retained [32]byte) (*DirectoryMixedSyncService, error) {
	mapped, err := s.mapping.MapDirectoryMixedDelta(batch)
	if err != nil {
		return nil, sso.ErrForbidden
	}
	commitment, err := batch.Commitment()
	if err != nil {
		return nil, sso.ErrForbidden
	}
	commitment = directoryMixedCommitment(commitment, mapped.Children)
	selected := *s
	selected.activeGroupWithdrawal = false
	if retained != directoryDiscoveredGroupWithdrawalCommitment(commitment) {
		return selected.restoreDiscoveredRoleWithdrawalProfile(batch, retained)
	}
	if len(mapped.Children) != 1 {
		return nil, sso.ErrForbidden
	}
	member, ordinary := mapped.Children[0].Membership()
	if !ordinary || member.Action != sso.DirectoryMembershipRemove {
		return nil, sso.ErrForbidden
	}
	selected.activeGroupWithdrawal = true
	selected.activeRoleWithdrawal = false
	selected.discoveredWithdrawal = true
	core := *s.core
	core.memberSourceProvenance = true
	if _, wrapped := core.config.ApplyAuthorization.(directoryDiscoveredGroupWithdrawalAuthorization); !wrapped {
		core.config.ApplyAuthorization = directoryDiscoveredGroupWithdrawalAuthorization{original: core.config.ApplyAuthorization}
	}
	selected.core = &core
	return &selected, nil
}
