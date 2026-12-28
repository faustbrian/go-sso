package postgres

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

const directoryRetainedRoleInventoryDriftAction = "identity.sso.directory-sync-inspect-retained-role-inventory-drift"

// DirectoryRetainedRoleInventoryDriftRequest selects a running native Apply or
// dry-run generation at its exact checkpoint, without caller-known resource IDs
// or proposed deltas. Limit is 1..128 and counts all retained team parents,
// including inactive and membership-only parents, before selecting role rows.
type DirectoryRetainedRoleInventoryDriftRequest struct {
	GenerationID          identity.CommandID
	ProviderID            sso.ProviderID
	MappingVersion        uint64
	PredecessorCheckpoint [32]byte
	Limit                 uint16
}

// DirectoryRetainedRoleInventoryDriftEntry preserves the original native
// parent's historical role, User resource and local identity beside an exact
// current-source drift observation. It is not effective access or a command.
// User retains the exact User owner's state and revision. A canonical User
// tombstone can make the retained role unexpected even while Drift.Source is
// InactiveUser; ordinary inactive Users remain conflict. An immutable mapping
// mismatch is conflict, never evidence of withdrawal.
type DirectoryRetainedRoleInventoryDriftEntry struct {
	Retained organizationpg.DirectoryTeamInventoryEntry
	User     scimpostgres.DirectoryUserObservation
	Drift    DirectoryGroupRoleDrift
}

// DirectoryRetainedRoleInventoryDrift is a complete parent-ordered preview of
// role-backed retained parents. Incomplete always has nil Roles, not a prefix.
// Complete empty means no role-backed parent was found in the bounded admitted
// inventory; it does not prove source deletion or authorize removal. Formatting
// redacts identities and JSON serialization fails closed.
type DirectoryRetainedRoleInventoryDrift struct {
	Roles    []DirectoryRetainedRoleInventoryDriftEntry
	Complete bool
}

// ObserveRetainedInventoryDrift discovers retained native role attribution and
// observes its exact historical SCIM Group/User edge without executing a delta.
// The source account requires the distinct action
// identity.sso.directory-sync-inspect-retained-role-inventory-drift through
// ObserveDirectoryRoleAuthorization; ordinary Apply or target-known inspection
// permission does not suffice. The original source/policy deadline
// bounds both inventory snapshots, two exact Group+User passes and attribution
// passes, and final provider/generation/authorization fences. Changes return
// zero, never a prefix. It creates no grants, revocations, receipts or cursor
// successors and supplies no cross-owner transaction or repair authority.
func (s *DirectoryGroupRoleSyncService) ObserveRetainedInventoryDrift(ctx context.Context, request DirectoryRetainedRoleInventoryDriftRequest) (out DirectoryRetainedRoleInventoryDrift, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryRetainedRoleInventoryDrift{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || ctx == nil || !providerID(string(request.ProviderID)) || request.MappingVersion == 0 ||
		request.PredecessorCheckpoint == ([32]byte{}) || request.Limit < 1 || request.Limit > maximumDirectoryGroupDriftBatch {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	inspector := *s.core
	inspector.applyAction = directoryRetainedRoleInventoryDriftAction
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
	scope := organizationpg.DirectoryTeamInventoryScope{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: organization.ID(batch.ProviderID),
		ConnectionID: organization.ID(batch.ConnectionID), SourceGeneration: provider.version, MappingVersion: provider.mapping,
	}
	first, err := inspector.organizations.ObserveDirectoryTeamInventory(ctx, scope, request.Limit)
	if err != nil {
		return out, providerError(ctx, err)
	}
	roles := directoryRetainedRoleEntries(first.Entries)
	states, err := s.readDirectoryRetainedRoleSources(ctx, admission.source, roles)
	if err != nil {
		return out, err
	}
	initial, err := s.readDirectoryRetainedRoleAttribution(ctx, roles, states)
	if err != nil {
		return out, err
	}
	current, err := s.readDirectoryRetainedRoleAttribution(ctx, roles, states)
	if err != nil {
		return out, err
	}
	if !slices.Equal(initial, current) {
		return out, sso.ErrDirectoryReconciliation
	}
	final, err := inspector.organizations.ObserveDirectoryTeamInventory(ctx, scope, request.Limit)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if final.Complete != first.Complete || !slices.Equal(final.Entries, first.Entries) {
		return out, sso.ErrDirectoryReconciliation
	}
	// Bracket both local passes and the inventory re-read with the original
	// exact source observation; a withdrawal during the second local pass must
	// not be concealed by two matching local rows.
	finalStates, err := s.readDirectoryRetainedRoleSources(ctx, admission.source, roles)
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
	reports := make([]DirectoryRetainedRoleInventoryDriftEntry, len(roles))
	for i, retained := range roles {
		expected := retained.Retained
		expected.ProviderVersion, expected.MappingVersion, expected.ConnectionVersion = provider.version, provider.mapping, admission.bindings.ConnectionVersion
		reports[i] = classifyDirectoryRetainedRoleInventoryDrift(retained, current[i].source, current[i].mapped, current[i].local, expected)
	}
	return DirectoryRetainedRoleInventoryDrift{Roles: reports, Complete: true}, nil
}

func directoryRetainedRoleEntries(entries []organizationpg.DirectoryTeamInventoryEntry) []organizationpg.DirectoryTeamInventoryEntry {
	var roles []organizationpg.DirectoryTeamInventoryEntry
	for _, entry := range entries {
		if entry.RetainedGrantVersion != 0 {
			roles = append(roles, entry)
		}
	}
	return roles
}

type directoryRetainedRoleObservation struct {
	source directoryRetainedRoleSourceObservation
	mapped bool
	local  directoryRoleDriftAttribution
}

type directoryRetainedRoleSourceObservation struct {
	edge scimpostgres.DirectoryGroupEdgeState
	user scimpostgres.DirectoryUserObservation
}

func (s *DirectoryGroupRoleSyncService) readDirectoryRetainedRoleSources(ctx context.Context, source scimpostgres.DirectorySourceObservation, roles []organizationpg.DirectoryTeamInventoryEntry) ([]directoryRetainedRoleSourceObservation, error) {
	if len(roles) == 0 {
		// Exact edge reads require an actual retained ID. This minimal discarded
		// source inventory fences the original source even for empty/over-budget
		// parents, without inventing an edge or renewing its admission deadline.
		_, err := s.core.config.Source.ReadDirectoryGroupInventory(ctx, source, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		return nil, providerError(ctx, err)
	}
	edges := make([]scimpostgres.DirectoryGroupRoleEdge, len(roles))
	users := make([]scimpostgres.DirectoryUserTarget, len(roles))
	for i, entry := range roles {
		edges[i] = scimpostgres.DirectoryGroupRoleEdge{GroupID: string(entry.Scope.GroupID), MemberResourceID: string(entry.Retained.MemberResourceID), UserID: entry.Scope.UserID}
		users[i] = scimpostgres.DirectoryUserTarget{ResourceID: string(entry.Retained.MemberResourceID), UserID: entry.Scope.UserID}
	}
	states, err := s.core.config.Source.ReadDirectoryGroupEdgeStates(ctx, source, edges)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if len(states) != len(roles) {
		return nil, sso.ErrUnavailable
	}
	userStates, err := s.core.config.Source.ReadDirectoryUserStates(ctx, source, users)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if len(userStates) != len(roles) {
		return nil, sso.ErrUnavailable
	}
	observed := make([]directoryRetainedRoleSourceObservation, len(roles))
	for i, state := range states {
		if _, err := directoryDriftSource(state); err != nil {
			return nil, err
		}
		observed[i] = directoryRetainedRoleSourceObservation{edge: state, user: userStates[i]}
	}
	return observed, nil
}

func (s *DirectoryGroupRoleSyncService) readDirectoryRetainedRoleAttribution(ctx context.Context, roles []organizationpg.DirectoryTeamInventoryEntry, states []directoryRetainedRoleSourceObservation) ([]directoryRetainedRoleObservation, error) {
	observed := make([]directoryRetainedRoleObservation, len(roles))
	for i, entry := range roles {
		observed[i] = directoryRetainedRoleObservation{source: states[i], mapped: s.matchesRoleSource(entry.Retained)}
		if !observed[i].mapped || !directoryRetainedRoleSourceProven(states[i]) {
			continue
		}
		local, err := s.core.readDirectoryRoleDriftProjection(ctx, entry.Retained)
		if err != nil {
			return nil, err
		}
		// A local read must still refer to the independently discovered exact
		// historical child, not a different role/member incarnation at this key.
		if local.observed && (local.value.Retained != entry.Retained || local.value.RetainedGrantVersion != entry.RetainedGrantVersion ||
			local.value.RetainedBindingVersion != entry.RetainedBindingVersion) {
			return nil, sso.ErrDirectoryReconciliation
		}
		observed[i].local = local
	}
	return observed, nil
}

func directoryRetainedRoleSourceProven(source directoryRetainedRoleSourceObservation) bool {
	return source.edge == scimpostgres.DirectoryGroupEdgePresent || source.edge == scimpostgres.DirectoryGroupEdgeAbsent ||
		source.edge == scimpostgres.DirectoryGroupEdgeInactiveUser && source.user.State == scimpostgres.DirectoryMembershipUserDeleted
}

func classifyDirectoryRetainedRoleInventoryDrift(retained organizationpg.DirectoryTeamInventoryEntry, source directoryRetainedRoleSourceObservation, mapped bool, local directoryRoleDriftAttribution, expected organizationpg.DirectoryTeamRoleSource) DirectoryRetainedRoleInventoryDriftEntry {
	if !mapped {
		source, local = directoryRetainedRoleSourceObservation{edge: scimpostgres.DirectoryGroupEdgeUnproven}, directoryRoleDriftAttribution{}
	}
	classificationSource := source.edge
	if classificationSource == scimpostgres.DirectoryGroupEdgeInactiveUser && source.user.State == scimpostgres.DirectoryMembershipUserDeleted {
		// The edge owner deliberately groups inactive and deleted Users. Only
		// the exact User owner can prove a canonical retained tombstone; retain
		// both original observations while reusing the absent-role classifier.
		classificationSource = scimpostgres.DirectoryGroupEdgeAbsent
	}
	drift := classifyDirectoryRoleDrift(classificationSource, local, expected)
	drift.Source = source.edge
	return DirectoryRetainedRoleInventoryDriftEntry{Retained: retained, User: source.user, Drift: drift}
}

func (DirectoryRetainedRoleInventoryDriftRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryRetainedRoleInventoryDriftRequest(redacted)")
}

func (DirectoryRetainedRoleInventoryDriftRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryRetainedRoleInventoryDriftRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryRetainedRoleInventoryDriftEntry) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryRetainedRoleInventoryDriftEntry(redacted)")
}

func (DirectoryRetainedRoleInventoryDriftEntry) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryRetainedRoleInventoryDriftEntry) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryRetainedRoleInventoryDrift) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryRetainedRoleInventoryDrift(redacted)")
}

func (DirectoryRetainedRoleInventoryDrift) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryRetainedRoleInventoryDrift) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
