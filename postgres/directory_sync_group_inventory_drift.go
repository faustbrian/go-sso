package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

const directoryGroupInventoryDriftAction = "identity.sso.directory-sync-inspect-group-inventory-drift"

// DirectoryGroupInventoryDriftRequest selects a running Apply or dry-run
// generation's exact provider, mapping and checkpoint, without Group/member
// IDs or proposed deltas. Both source budgets must be positive and within the
// SCIM owner's configured snapshot limits; their byte bounds count stored
// Resource JSON including retained tombstones. MaximumEdges must be 1..128 and
// separately bounds all direct User references before mapping or local reads.
type DirectoryGroupInventoryDriftRequest struct {
	GenerationID          identity.CommandID
	ProviderID            sso.ProviderID
	MappingVersion        uint64
	PredecessorCheckpoint [32]byte
	GroupBudget           scim.SnapshotBudget
	UserBudget            scim.SnapshotBudget
	MaximumEdges          int
}

// DirectoryGroupInventoryDisposition explains which exact positive source
// candidates could be compared. None authorizes a grant, repair or withdrawal.
type DirectoryGroupInventoryDisposition uint8

const (
	// DirectoryGroupInventoryMapped means the immutable mapping accepted the
	// actual persisted local User link and its exact edge was observed.
	DirectoryGroupInventoryMapped DirectoryGroupInventoryDisposition = iota + 1
	// DirectoryGroupInventoryUnprovenUser means the referenced User is missing
	// or has no proven activity. No mapping or organization attribution is read.
	DirectoryGroupInventoryUnprovenUser
	// DirectoryGroupInventoryMappingMismatch means the scope/version, source
	// IDs or actual local link did not select a target in the immutable mapping.
	// No organization attribution is read for that candidate.
	DirectoryGroupInventoryMappingMismatch
)

// DirectoryGroupInventoryDriftEntry describes one explicit direct User
// reference from a retained live Group. User is the exact native resource and
// persisted local link, or zero when absent. TeamID exists only after exact
// mapping selection. Group metadata is native per-resource state, never a
// collection revision. Unproven/mismatched candidates are Conflict with no
// local-attribution flags. Formatting is redacted and JSON fails closed.
type DirectoryGroupInventoryDriftEntry struct {
	GroupID          string
	GroupRevision    scim.Version
	GroupGeneration  uint64
	GroupCommandID   identity.CommandID
	MemberResourceID string
	User             scimpostgres.DirectoryUserInventoryEntry
	TeamID           organization.ID
	Disposition      DirectoryGroupInventoryDisposition
	Drift            scimorganization.DirectoryMembershipDrift
}

// DirectoryGroupInventoryDrift is complete only for the bounded positive
// direct-User preview. Memberships follows source Group order and direct member
// order. Nested Group references and deleted Groups are omitted, not flattened
// or classified as absent. Complete=false has nil Memberships and means a
// source or candidate budget was exceeded. Errors return zero. Neither complete
// nor empty establishes reverse/omission, role or whole-directory reconciliation.
// Formatting is redacted, JSON fails closed, and this is not cacheable authority.
type DirectoryGroupInventoryDrift struct {
	Memberships []DirectoryGroupInventoryDriftEntry
	Complete    bool
}

// ObserveInventoryDrift discovers positive direct User membership drift under
// the distinct identity.sso.directory-sync-inspect-group-inventory-drift action
// in the existing ApplyAuthorization owner. Target-known inspection or Apply
// permission is not enumeration permission. This performs no writes and needs
// no caller IDs, delta, command, human session, route, migration or scheduler.
//
// Complete retained Group and User inventories share the original source scope
// and deadline. Exact persisted local User links must match the immutable mapper
// before existing edge/organization reads are allowed. Two edge/local passes and
// repeated complete inventories reject changing observations; provider,
// generation and actor-epoch checks remain with their existing owners. Budgets
// also require those fresh final checks and disclose no prefix. This is bounded
// observation, not a transaction spanning owners or an acceptance/repair policy.
func (s *DirectoryGroupSyncService) ObserveInventoryDrift(ctx context.Context, request DirectoryGroupInventoryDriftRequest) (out DirectoryGroupInventoryDrift, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryGroupInventoryDrift{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.pool == nil || ctx == nil || !providerID(string(request.ProviderID)) || request.MappingVersion == 0 ||
		request.PredecessorCheckpoint == ([32]byte{}) || request.MaximumEdges < 1 || request.MaximumEdges > maximumDirectoryGroupDriftBatch ||
		request.GroupBudget.Resources < 1 || request.GroupBudget.Bytes < 1 || request.UserBudget.Resources < 1 || request.UserBudget.Bytes < 1 {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	inspector := *s
	inspector.applyAction = directoryGroupInventoryDriftAction
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	batch, resolved, err := inspector.resolveOpaqueBatch(ctx, request.GenerationID, sso.DirectoryDeltaBatch{
		TenantID: inspector.scope.TenantID, OrganizationID: inspector.scope.OrganizationID, ConnectionID: inspector.scope.ConnectionID,
		ProviderID: request.ProviderID, MappingVersion: request.MappingVersion, PredecessorCheckpoint: request.PredecessorCheckpoint,
	})
	if err != nil {
		return out, err
	}
	generation, admission := resolved.stored.current, resolved.admission
	if generation.State != DirectorySyncRunning || generation.Checkpoint != batch.PredecessorCheckpoint ||
		generation.Mode != DirectorySyncApply && generation.Mode != DirectorySyncDryRun {
		return out, sso.ErrDirectoryReconciliation
	}
	ctx, finish := context.WithDeadline(ctx, admission.validUntil)
	defer finish()
	provider, err := inspector.readDirectoryDriftProvider(ctx, generation)
	if err != nil {
		return out, err
	}
	first, err := inspector.readDirectoryGroupInventorySource(ctx, admission.source, request)
	if err != nil {
		return out, err
	}
	plan, complete, err := planDirectoryGroupInventoryDrift(batch, inspector.config.Mapping, first, request.MaximumEdges)
	if err != nil {
		return out, err
	}
	var observations []directoryGroupDriftObservation
	if complete && len(plan.edges) > 0 {
		observations, err = inspector.readDirectoryGroupDrift(ctx, admission.source, plan.edges, plan.targets)
		if err != nil {
			return out, err
		}
		current, err := inspector.readDirectoryGroupDrift(ctx, admission.source, plan.edges, plan.targets)
		if err != nil {
			return out, err
		}
		if !slices.Equal(observations, current) {
			return out, sso.ErrDirectoryReconciliation
		}
	}
	current, err := inspector.readDirectoryGroupInventorySource(ctx, admission.source, request)
	if err != nil {
		return out, err
	}
	if !reflect.DeepEqual(first, current) {
		return out, sso.ErrDirectoryReconciliation
	}
	if err := inspector.recheckDirectoryDrift(ctx, batch, resolved, provider); err != nil {
		return out, err
	}
	if !complete {
		return out, nil
	}
	for i, observed := range observations {
		// Only explicit positive references belong to this preview. A changed
		// point read cannot turn it into absence/withdrawal reconciliation.
		if observed.source != scimorganization.DirectorySourceMembershipPresent && observed.source != scimorganization.DirectorySourceMembershipInactiveUser {
			return out, sso.ErrDirectoryReconciliation
		}
		local := observed.local
		drift, err := scimorganization.ClassifyDirectoryMembershipDrift(observed.source, scimorganization.DirectoryLocalMembership{
			Observed: local.observed, Attributed: local.membership.Source, Local: local.membership.Local,
		})
		if err != nil {
			return out, err
		}
		plan.entries[plan.indices[i]].Drift = drift
	}
	return DirectoryGroupInventoryDrift{Memberships: plan.entries, Complete: true}, nil
}

type directoryGroupInventorySource struct {
	groups scimpostgres.DirectoryGroupInventory
	users  scimpostgres.DirectoryUserInventory
}

func (s *DirectoryGroupSyncService) readDirectoryGroupInventorySource(ctx context.Context, original scimpostgres.DirectorySourceObservation, request DirectoryGroupInventoryDriftRequest) (directoryGroupInventorySource, error) {
	groups, err := s.config.Source.ReadDirectoryGroupInventory(ctx, original, request.GroupBudget)
	if err != nil {
		return directoryGroupInventorySource{}, providerError(ctx, err)
	}
	users, err := s.config.Source.ReadDirectoryUserInventory(ctx, original, request.UserBudget)
	if err != nil {
		return directoryGroupInventorySource{}, providerError(ctx, err)
	}
	return directoryGroupInventorySource{groups: groups, users: users}, nil
}

type directoryGroupInventoryPlan struct {
	entries []DirectoryGroupInventoryDriftEntry
	indices []int
	edges   []scimpostgres.DirectoryGroupRoleEdge
	targets []organizationpg.DirectoryTeamGrantScope
}

func planDirectoryGroupInventoryDrift(batch sso.DirectoryDeltaBatch, mapper scimorganization.DirectoryMapper, source directoryGroupInventorySource, maximum int) (directoryGroupInventoryPlan, bool, error) {
	if !source.groups.Complete || !source.users.Complete {
		return directoryGroupInventoryPlan{}, false, nil
	}
	return planDirectoryGroupInventoryEntries(batch, mapper, source.groups.Groups, source.users.Users, maximum)
}

func planDirectoryGroupInventoryEntries(batch sso.DirectoryDeltaBatch, mapper scimorganization.DirectoryMapper, groups []scimpostgres.DirectoryGroupInventoryEntry, observedUsers []scimpostgres.DirectoryUserInventoryEntry, maximum int) (directoryGroupInventoryPlan, bool, error) {
	users := make(map[string]scimpostgres.DirectoryUserInventoryEntry, len(observedUsers))
	for _, user := range observedUsers {
		users[user.ResourceID] = user
	}
	plan := directoryGroupInventoryPlan{entries: make([]DirectoryGroupInventoryDriftEntry, 0)}
	for _, group := range groups {
		if group.Deleted {
			continue
		}
		for _, member := range group.Members {
			if member.Type != "User" {
				continue
			}
			if len(plan.entries) >= maximum {
				return directoryGroupInventoryPlan{}, false, nil
			}
			user, found := users[member.ResourceID]
			entry := DirectoryGroupInventoryDriftEntry{
				GroupID: group.ResourceID, GroupRevision: group.Revision, GroupGeneration: group.Generation, GroupCommandID: group.CommandID,
				MemberResourceID: member.ResourceID, User: user, Disposition: DirectoryGroupInventoryUnprovenUser,
				Drift: scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftConflict},
			}
			if found && user.State != 0 {
				target, err := mapper.SelectDirectoryGroupTarget(scimorganization.DirectoryGroupMappingObservation{
					TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: batch.ProviderID, ConnectionID: batch.ConnectionID,
					MappingVersion: batch.MappingVersion, GroupID: group.ResourceID, MemberID: member.ResourceID, UserID: user.UserID,
				})
				switch {
				case errors.Is(err, scimorganization.ErrMappingDenied):
					entry.Disposition = DirectoryGroupInventoryMappingMismatch
				case err != nil:
					return directoryGroupInventoryPlan{}, false, sso.ErrInvalidInput
				default:
					entry.TeamID, entry.Disposition = target.TeamID, DirectoryGroupInventoryMapped
					plan.indices = append(plan.indices, len(plan.entries))
					plan.edges = append(plan.edges, scimpostgres.DirectoryGroupRoleEdge{GroupID: group.ResourceID, MemberResourceID: member.ResourceID, UserID: user.UserID})
					plan.targets = append(plan.targets, organizationpg.DirectoryTeamGrantScope{
						TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
						GroupID: organization.ID(group.ResourceID), TeamID: target.TeamID, UserID: target.UserID,
					})
				}
			}
			plan.entries = append(plan.entries, entry)
		}
	}
	return plan, true, nil
}

func (DirectoryGroupInventoryDriftRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDriftRequest(redacted)")
}

func (DirectoryGroupInventoryDriftRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryGroupInventoryDriftEntry) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDriftEntry(redacted)")
}

func (DirectoryGroupInventoryDriftEntry) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftEntry) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryGroupInventoryDrift) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDrift(redacted)")
}

func (DirectoryGroupInventoryDrift) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDrift) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
