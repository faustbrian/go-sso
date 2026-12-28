package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

const directoryRetainedMemberInventoryDriftAction = "identity.sso.directory-sync-inspect-retained-member-inventory-drift"

// DirectoryRetainedMemberInventoryDriftRequest selects a running native Apply
// or dry-run generation at its exact checkpoint, without known resource IDs or
// proposed deltas. Limit is 1..128 and counts ALL retained parents before role-
// free membership candidates are selected. Install Organization's optional
// DirectoryTeamMemberMigrationSource and existing retained inventory prerequisites.
type DirectoryRetainedMemberInventoryDriftRequest struct {
	GenerationID          identity.CommandID
	ProviderID            sso.ProviderID
	MappingVersion        uint64
	PredecessorCheckpoint [32]byte
	Limit                 uint16
}

// DirectoryRetainedMemberInventoryDriftEntry keeps the exact retained parent
// and optional last-member-write Source beside current native observations.
// Source is Unproven for legacy attribution, changed source incarnations or
// immutable mapping mismatch. User is the exact current SCIM owner observation,
// not a guessed mapping. Drift never selects a repair or proves unique origin;
// an UnexpectedSourceGrant does not authorize removal of this or sibling grants.
type DirectoryRetainedMemberInventoryDriftEntry struct {
	Retained organizationpg.DirectoryTeamMemberInventoryEntry
	User     scimpostgres.DirectoryUserObservation
	Source   scimpostgres.DirectoryGroupEdgeState
	Drift    scimorganization.DirectoryMembershipDrift
}

// DirectoryRetainedMemberInventoryDrift is a parent-ordered membership-only
// preview. Complete refers to the bounded whole parent inventory, not proof of
// every candidate. Incomplete always has nil Memberships; a complete empty list
// proves neither source absence nor removal eligibility. Role-backed parents
// belong to the separate unchanged role preview. This is private, not authority.
type DirectoryRetainedMemberInventoryDrift struct {
	Memberships []DirectoryRetainedMemberInventoryDriftEntry
	Complete    bool
}

// ObserveRetainedMemberInventoryDrift discovers role-free retained parents and
// compares only their exact last authenticated member writes with current SCIM
// Group/User evidence. The source account must separately permit
// identity.sso.directory-sync-inspect-retained-member-inventory-drift through
// ObserveDirectoryGroupAuthorization. Apply, positive inventory and role
// inspection permission do not suffice. No existing authorization default changes.
//
// Repeated bounded inventory, exact edge/User and local observations retain the
// original source/connection/policy window and final provider, generation and
// actor-epoch checks. Changed observations return zero, never a prefix. Legacy,
// stale-incarnation, unmapped, inactive or unproven candidates remain Conflict.
// This performs no writes, grant withdrawal, receipt, checkpoint advancement,
// composition, cross-owner transaction or repair; no report establishes sibling
// uniqueness or authorizes absence-based removal.
func (s *DirectoryGroupSyncService) ObserveRetainedMemberInventoryDrift(ctx context.Context, request DirectoryRetainedMemberInventoryDriftRequest) (out DirectoryRetainedMemberInventoryDrift, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryRetainedMemberInventoryDrift{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.pool == nil || ctx == nil || !providerID(string(request.ProviderID)) || request.MappingVersion == 0 ||
		request.PredecessorCheckpoint == ([32]byte{}) || request.Limit < 1 || request.Limit > maximumDirectoryGroupDriftBatch {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	inspector := *s
	inspector.applyAction = directoryRetainedMemberInventoryDriftAction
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
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
		ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID), SourceGeneration: provider.version, MappingVersion: provider.mapping}
	first, err := inspector.organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, request.Limit)
	if err != nil {
		return out, providerError(ctx, err)
	}
	members := directoryRetainedMemberEntries(first.Entries)
	mapped := make([]bool, len(members))
	for i, entry := range members {
		mapped[i], err = matchesDirectoryRetainedMember(batch, inspector.config.Mapping, entry, provider, admission.bindings.ConnectionVersion)
		if err != nil {
			return out, err
		}
	}
	states, err := inspector.readDirectoryRetainedMemberSources(ctx, admission.source, members, mapped)
	if err != nil {
		return out, err
	}
	initial, err := inspector.readDirectoryRetainedMemberTargets(ctx, members, states)
	if err != nil {
		return out, err
	}
	current, err := inspector.readDirectoryRetainedMemberTargets(ctx, members, states)
	if err != nil {
		return out, err
	}
	if !slices.Equal(initial, current) {
		return out, sso.ErrDirectoryReconciliation
	}
	final, err := inspector.organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, request.Limit)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if final.Complete != first.Complete || !slices.Equal(final.Entries, first.Entries) {
		return out, sso.ErrDirectoryReconciliation
	}
	finalStates, err := inspector.readDirectoryRetainedMemberSources(ctx, admission.source, members, mapped)
	if err != nil {
		return out, err
	}
	if !slices.Equal(states, finalStates) {
		return out, sso.ErrDirectoryReconciliation
	}
	if _, err := admission.source.Bindings(); err != nil {
		return out, providerError(ctx, err)
	}
	if err := inspector.recheckDirectoryDrift(ctx, batch, resolved, provider); err != nil {
		return out, err
	}
	if !final.Complete {
		return out, nil
	}
	reports := make([]DirectoryRetainedMemberInventoryDriftEntry, len(members))
	for i, retained := range members {
		reports[i], err = classifyDirectoryRetainedMemberInventoryDrift(retained, states[i], mapped[i], current[i])
		if err != nil {
			return out, err
		}
	}
	return DirectoryRetainedMemberInventoryDrift{Memberships: reports, Complete: true}, nil
}

func directoryRetainedMemberEntries(entries []organizationpg.DirectoryTeamMemberInventoryEntry) []organizationpg.DirectoryTeamMemberInventoryEntry {
	var members []organizationpg.DirectoryTeamMemberInventoryEntry
	for _, entry := range entries {
		if entry.Parent.RetainedGrantVersion == 0 {
			members = append(members, entry)
		}
	}
	return members
}

func matchesDirectoryRetainedMember(batch sso.DirectoryDeltaBatch, mapper scimorganization.DirectoryMapper, entry organizationpg.DirectoryTeamMemberInventoryEntry, provider directoryRoleProviderAuthority, connectionVersion uint64) (bool, error) {
	parent, source := entry.Parent, entry.Source
	if parent.RetainedGrantVersion != 0 || parent.Version == 0 || parent.MemberVersion == 0 || source.Scope != parent.Scope ||
		source.ProviderVersion != provider.version || source.MappingVersion != provider.mapping || source.ConnectionVersion != connectionVersion ||
		source.ProviderVersion == 0 || source.MappingVersion == 0 || source.ConnectionVersion == 0 {
		return false, nil
	}
	if _, err := identity.ParseSubjectID(string(source.MemberResourceID)); err != nil {
		return false, nil
	}
	if _, err := identity.ParseSubjectID(string(parent.Scope.GroupID)); err != nil {
		return false, nil
	}
	target, err := mapper.SelectDirectoryGroupTarget(scimorganization.DirectoryGroupMappingObservation{
		TenantID: parent.Scope.TenantID, OrganizationID: parent.Scope.OrganizationID, ProviderID: sso.ProviderID(parent.Scope.ProviderID),
		ConnectionID: string(parent.Scope.ConnectionID), MappingVersion: source.MappingVersion, GroupID: string(parent.Scope.GroupID),
		MemberID: string(source.MemberResourceID), UserID: parent.Scope.UserID,
	})
	if errors.Is(err, scimorganization.ErrMappingDenied) {
		return false, nil
	}
	if err != nil {
		return false, sso.ErrInvalidInput
	}
	return parent.Scope.TenantID == batch.TenantID && parent.Scope.OrganizationID == batch.OrganizationID &&
		parent.Scope.ProviderID == organization.ID(batch.ProviderID) && parent.Scope.ConnectionID == organization.ID(batch.ConnectionID) &&
		source.MappingVersion == batch.MappingVersion && target.TeamID == parent.Scope.TeamID && target.UserID == parent.Scope.UserID, nil
}

type directoryRetainedMemberSourceObservation struct {
	edge scimpostgres.DirectoryGroupEdgeState
	user scimpostgres.DirectoryUserObservation
}

func (s *DirectoryGroupSyncService) readDirectoryRetainedMemberSources(ctx context.Context, source scimpostgres.DirectorySourceObservation, members []organizationpg.DirectoryTeamMemberInventoryEntry, mapped []bool) ([]directoryRetainedMemberSourceObservation, error) {
	states := make([]directoryRetainedMemberSourceObservation, len(members))
	var edges []scimpostgres.DirectoryGroupRoleEdge
	var users []scimpostgres.DirectoryUserTarget
	var indices []int
	for i, member := range members {
		states[i].edge = scimpostgres.DirectoryGroupEdgeUnproven
		if !mapped[i] {
			continue
		}
		edges = append(edges, scimpostgres.DirectoryGroupRoleEdge{GroupID: string(member.Parent.Scope.GroupID), MemberResourceID: string(member.Source.MemberResourceID), UserID: member.Parent.Scope.UserID})
		users = append(users, scimpostgres.DirectoryUserTarget{ResourceID: string(member.Source.MemberResourceID), UserID: member.Parent.Scope.UserID})
		indices = append(indices, i)
	}
	if len(edges) == 0 {
		// No attributed ID may be guessed for legacy, empty or over-budget
		// parents. Fence the original source using a discarded bounded read.
		_, err := s.config.Source.ReadDirectoryGroupInventory(ctx, source, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		return states, providerError(ctx, err)
	}
	edgeStates, err := s.config.Source.ReadDirectoryGroupEdgeStates(ctx, source, edges)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	userStates, err := s.config.Source.ReadDirectoryUserStates(ctx, source, users)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if len(edgeStates) != len(indices) || len(userStates) != len(indices) {
		return nil, sso.ErrUnavailable
	}
	for i, index := range indices {
		if _, err := directoryDriftSource(edgeStates[i]); err != nil {
			return nil, err
		}
		states[index] = directoryRetainedMemberSourceObservation{edge: edgeStates[i], user: userStates[i]}
	}
	return states, nil
}

func directoryRetainedMemberSourceProven(state directoryRetainedMemberSourceObservation) bool {
	return (state.edge == scimpostgres.DirectoryGroupEdgePresent || state.edge == scimpostgres.DirectoryGroupEdgeAbsent) &&
		state.user.State == scimpostgres.DirectoryMembershipUserActive
}

func (s *DirectoryGroupSyncService) readDirectoryRetainedMemberTargets(ctx context.Context, members []organizationpg.DirectoryTeamMemberInventoryEntry, states []directoryRetainedMemberSourceObservation) ([]directoryDriftProjection, error) {
	locals := make([]directoryDriftProjection, len(members))
	for i, member := range members {
		// A listed edge to a deactivated or deleted User is not proven drift
		// evidence, but the retained lane still needs its exact local target to
		// withdraw this connection's contribution. Classification ignores it.
		if _, withdrawal := directorySourcePassRetainedGroupWithdrawalProfile(states[i]); !directoryRetainedMemberSourceProven(states[i]) && !withdrawal {
			continue
		}
		local, err := s.readDirectoryDriftProjection(ctx, member.Parent.Scope)
		if err != nil {
			return nil, err
		}
		locals[i] = local
	}
	return locals, nil
}

func classifyDirectoryRetainedMemberInventoryDrift(retained organizationpg.DirectoryTeamMemberInventoryEntry, state directoryRetainedMemberSourceObservation, mapped bool, local directoryDriftProjection) (DirectoryRetainedMemberInventoryDriftEntry, error) {
	if !mapped || state.user.State == 0 {
		state = directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeUnproven}
	}
	if !directoryRetainedMemberSourceProven(state) || local.membership.Version != retained.Parent.Version || local.membership.MemberVersion != retained.Parent.MemberVersion {
		local = directoryDriftProjection{}
	}
	source, err := directoryDriftSource(state.edge)
	if err != nil {
		return DirectoryRetainedMemberInventoryDriftEntry{}, err
	}
	drift, err := scimorganization.ClassifyDirectoryMembershipDrift(source, scimorganization.DirectoryLocalMembership{Observed: local.observed, Attributed: local.membership.Source, Local: local.membership.Local})
	if err != nil {
		return DirectoryRetainedMemberInventoryDriftEntry{}, err
	}
	return DirectoryRetainedMemberInventoryDriftEntry{Retained: retained, User: state.user, Source: state.edge, Drift: drift}, nil
}

func (DirectoryRetainedMemberInventoryDriftRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryRetainedMemberInventoryDriftRequest(redacted)")
}

func (DirectoryRetainedMemberInventoryDriftEntry) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryRetainedMemberInventoryDriftEntry(redacted)")
}

func (DirectoryRetainedMemberInventoryDrift) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryRetainedMemberInventoryDrift(redacted)")
}

func (DirectoryRetainedMemberInventoryDriftRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryRetainedMemberInventoryDriftRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryRetainedMemberInventoryDriftEntry) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryRetainedMemberInventoryDriftEntry) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryRetainedMemberInventoryDrift) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryRetainedMemberInventoryDrift) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
