package postgres

import (
	"context"
	"slices"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

const (
	directorySourcePassRetainedRoleInactiveUserWithdrawal       = "retained-role-inactive-user-withdrawal"
	directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal = "retained-role-absent-inactive-user-withdrawal"
)

// A role-bearing Group's retained parent is withdrawn through the role fence.
// The retained lane withdraws it only for an edge, listed or absent, to a User
// the source deactivated or deleted: the Users lane never withdraws a team
// role. An absent edge to an active User remains
// ApplyDiscoveredRoleWithdrawal's separate profile.
func (s *DirectoryMixedSyncService) observeSourcePassRetainedRoles(ctx context.Context, batch sso.DirectoryDeltaBatch,
	resolved directoryGroupResolution, entries []organizationpg.DirectoryTeamMemberInventoryEntry) (directoryDiscoveredRoleWithdrawalEntries, error) {
	var roles []organizationpg.DirectoryTeamInventoryEntry
	for _, entry := range entries {
		if entry.Parent.RetainedGrantVersion != 0 {
			roles = append(roles, entry.Parent)
		}
	}
	if len(roles) == 0 {
		return directoryDiscoveredRoleWithdrawalEntries{}, nil
	}
	core, generation := s.core, resolved.stored.current
	mapped := make([]bool, len(roles))
	intents := make([]scimorganization.DirectoryMixedBatch, len(roles))
	var err error
	for i, role := range roles {
		intents[i], mapped[i], err = s.mapDiscoveredRoleWithdrawal(batch, role, generation.ProviderVersion, resolved.admission.bindings.ConnectionVersion)
		if err != nil {
			return directoryDiscoveredRoleWithdrawalEntries{}, err
		}
	}
	states, locals, err := core.readSourcePassRetainedRoles(ctx, resolved, roles, mapped)
	if err != nil {
		return directoryDiscoveredRoleWithdrawalEntries{}, err
	}
	return directoryDiscoveredRoleWithdrawalEntries{roles: roles, mapped: mapped, intents: intents, states: states, locals: locals}, nil
}

func (s *DirectoryGroupSyncService) readSourcePassRetainedRoles(ctx context.Context, resolved directoryGroupResolution,
	roles []organizationpg.DirectoryTeamInventoryEntry, mapped []bool) ([]directoryRetainedRoleSourceObservation, []directoryRoleDriftAttribution, error) {
	reader := DirectoryGroupRoleSyncService{core: s}
	states, err := reader.readDirectoryRetainedRoleSources(ctx, resolved.admission.source, roles)
	if err != nil {
		return nil, nil, err
	}
	locals := make([]directoryRoleDriftAttribution, len(roles))
	for i, role := range roles {
		if _, selected := directorySourcePassRetainedRoleProfile(states[i]); !mapped[i] || !selected {
			continue
		}
		locals[i], err = s.readDirectoryRoleDriftProjection(ctx, role.Retained)
		if err != nil {
			return nil, nil, err
		}
	}
	return states, locals, nil
}

func (s *DirectoryGroupSyncService) recheckSourcePassRetainedRoles(ctx context.Context, resolved directoryGroupResolution, observed directoryDiscoveredRoleWithdrawalEntries) error {
	if len(observed.roles) == 0 {
		return nil
	}
	states, locals, err := s.readSourcePassRetainedRoles(ctx, resolved, observed.roles, observed.mapped)
	if err != nil {
		return err
	}
	if !slices.Equal(observed.states, states) || !slices.Equal(observed.locals, locals) {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}

func directorySourcePassRetainedRoleProfile(state directoryRetainedRoleSourceObservation) (string, bool) {
	profile, _ := directorySourcePassRetainedGroupWithdrawalProfile(directoryRetainedMemberSourceObservation(state))
	switch profile {
	case directorySourcePassRetainedInactiveUserWithdrawal:
		return directorySourcePassRetainedRoleInactiveUserWithdrawal, true
	case directorySourcePassRetainedAbsentInactiveUserWithdrawal:
		return directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal, true
	default:
		return "", false
	}
}

func (s *DirectoryMixedSyncService) selectSourcePassRetainedRoleEffects(key directorySourcePassGeneration, batch sso.DirectoryDeltaBatch,
	observed directoryDiscoveredRoleWithdrawalEntries) ([]sso.DirectoryDelta, error) {
	var effects []sso.DirectoryDelta
	for i, retained := range observed.roles {
		local := observed.locals[i]
		profile, selected := directorySourcePassRetainedRoleProfile(observed.states[i])
		if !observed.mapped[i] || !selected || !local.observed ||
			!local.value.Membership.Source || local.value.Membership.Version != retained.Version || local.value.Membership.MemberVersion != retained.MemberVersion ||
			local.value.Retained != retained.Retained || local.value.RetainedGrantVersion != retained.RetainedGrantVersion ||
			local.value.RetainedBindingVersion != retained.RetainedBindingVersion {
			continue
		}
		role, ok := observed.intents[i].Children[0].Role()
		if !ok || role.Membership.Action != sso.DirectoryMembershipRemove {
			return nil, sso.ErrDirectoryReconciliation
		}
		id, err := directorySourcePassGroupChildCommandID(key, profile, role.Membership, role.RoleID)
		if err != nil {
			return nil, err
		}
		delta, err := sso.NewDirectoryGroupMembershipDelta(id, role.Membership.GroupID, role.Membership.MemberID, role.Membership.Action)
		if err != nil {
			return nil, err
		}
		one := batch
		one.Deltas = []sso.DirectoryDelta{delta}
		mapped, err := s.mapping.MapDirectoryMixedDelta(one)
		if err != nil || len(mapped.Children) != 1 {
			return nil, sso.ErrDirectoryReconciliation
		}
		actual, ok := mapped.Children[0].Role()
		role.Membership.CommandID = id
		if !ok || actual != role {
			return nil, sso.ErrDirectoryReconciliation
		}
		effects = append(effects, delta)
	}
	return effects, nil
}

// A held retained-lane role child is only ever an inactive-User profile; its
// deterministic command ID proves which one on recovery too.
func (p *directorySyncChild) requireRetainedRoleInactiveUserWithdrawal(role scimorganization.DirectoryRoleIntent) (directoryInactiveUserWithdrawal, error) {
	if role.Membership.Action != sso.DirectoryMembershipRemove {
		return directoryNoInactiveUserWithdrawal, sso.ErrDirectoryReconciliation
	}
	return p.retainedChildProfile(role.Membership, role.RoleID,
		directorySourcePassRetainedRoleInactiveUserWithdrawal, directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal)
}
