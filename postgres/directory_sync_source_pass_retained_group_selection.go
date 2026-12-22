package postgres

import (
	"context"
	"slices"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func directorySourcePassRetainedScope(key directorySourcePassGeneration) organizationpg.DirectoryTeamInventoryScope {
	return organizationpg.DirectoryTeamInventoryScope{TenantID: key.scope.TenantID, OrganizationID: key.scope.OrganizationID,
		ProviderID: organization.ID(key.scope.ProviderID), ConnectionID: organization.ID(key.scope.ConnectionID),
		SourceGeneration: key.generation.ProviderVersion, MappingVersion: key.generation.MappingVersion}
}

// One bounded native parent page is selected, never a repeated scan from zero.
// Original SCIM terminal custody supplies only the original observation/epoch;
// each candidate still needs provenance and either the mapped active User with
// an exact absent direct edge, or a listed or absent edge to a User the source
// deactivated or deleted, followed by the incumbent locked child fences before
// mutation.
// directorySourcePassRetainedGroupWithdrawalProfile selects the profile, and
// directorySourcePassGroupChildCommandID binds it into the child command ID.
func (s *DirectoryMixedSyncService) selectDirectorySourcePassRetainedGroupEffects(ctx context.Context,
	selection directorySourcePassPageSelection, request DirectorySourcePassAdvanceRequest, attempt *directorySourcePassAdvanceAttempt) (directorySourcePassFrontier, []sso.DirectoryDelta, error) {
	var zero directorySourcePassFrontier
	key, before := selection.key, selection.before
	if attempt == nil || !s.activeGroupWithdrawal || !s.core.memberSourceProvenance || request.MaximumEdges < 1 || request.MaximumEdges > 128 {
		return zero, nil, sso.ErrForbidden
	}
	source := s.core.config.Source
	custody, err := source.PrepareDirectorySourcePassAdvanceCustody(ctx, scimpostgres.DirectorySourcePassUserTerminal, before.terminal)
	if err != nil {
		return zero, nil, providerError(ctx, err)
	}
	wantEpoch := scimpostgres.DirectorySourceEpoch{Scope: key.scope, ConnectionVersion: before.connectionVersion, Revision: before.epoch}
	original, err := source.RestoreDirectorySourcePassChildObservation(ctx, custody, wantEpoch)
	if err != nil {
		return zero, nil, providerError(ctx, err)
	}
	epoch, err := source.ReadDirectorySourceEpoch(ctx, original)
	if err != nil || epoch != wantEpoch {
		return zero, nil, sso.ErrDirectoryReconciliation
	}
	batch := directorySourcePassOriginalBatch(key)
	admission, err := s.core.authorizeBatchAgainstSource(ctx, key.generation.ID, batch, original)
	if err != nil {
		return zero, nil, err
	}
	if admission.scope != attempt.admission.scope || admission.epoch != attempt.admission.epoch {
		return zero, nil, sso.ErrForbidden
	}
	if admission.validUntil.Before(attempt.admission.validUntil) {
		attempt.admission.validUntil = admission.validUntil
	}
	resolved := directoryGroupResolution{stored: storedDirectoryGeneration{current: key.generation}, admission: admission}
	ctx, cancel := context.WithDeadline(ctx, admission.validUntil)
	defer cancel()
	scope := directorySourcePassRetainedScope(key)
	var after organizationpg.DirectoryTeamMemberInventoryCursor
	if before.phase == directorySourcePassRetainedGroups {
		after, err = s.openSourcePassRetainedGroupCursor(ctx, key, before)
		if err != nil {
			return zero, nil, err
		}
	}
	limit := uint16(request.MaximumEdges)
	page, err := s.core.organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, after, limit)
	if err != nil {
		return zero, nil, providerError(ctx, err)
	}
	observed, err := s.observeDiscoveredGroupWithdrawalEntries(ctx, batch, resolved, page.Entries)
	if err != nil {
		return zero, nil, err
	}
	roles, err := s.observeSourcePassRetainedRoles(ctx, batch, resolved, page.Entries)
	if err != nil {
		return zero, nil, err
	}
	var effects []sso.DirectoryDelta
	for i, retained := range observed.members {
		local := observed.locals[i]
		profile, selected := directorySourcePassRetainedGroupWithdrawalProfile(observed.states[i])
		if !observed.mapped[i] || !selected || !local.observed ||
			!local.membership.Source || local.membership.Version != retained.Parent.Version || local.membership.MemberVersion != retained.Parent.MemberVersion {
			continue
		}
		member, ok := observed.intents[i].Children[0].Membership()
		if !ok || member.Action != sso.DirectoryMembershipRemove {
			return zero, nil, sso.ErrDirectoryReconciliation
		}
		id, err := directorySourcePassGroupChildCommandID(key, profile, member, "")
		if err != nil {
			return zero, nil, err
		}
		delta, err := sso.NewDirectoryGroupMembershipDelta(id, member.GroupID, member.MemberID, member.Action)
		if err != nil {
			return zero, nil, err
		}
		// Remap the deterministic child, preserving the existing typed policy;
		// inventory itself never supplies an identity or ownership decision.
		one := batch
		one.Deltas = []sso.DirectoryDelta{delta}
		mapped, err := s.mapping.MapDirectoryMixedDelta(one)
		if err != nil || len(mapped.Children) != 1 {
			return zero, nil, sso.ErrDirectoryReconciliation
		}
		actual, ok := mapped.Children[0].Membership()
		member.CommandID = id
		if !ok || actual != member {
			return zero, nil, sso.ErrDirectoryReconciliation
		}
		effects = append(effects, delta)
	}
	roleEffects, err := s.selectSourcePassRetainedRoleEffects(key, batch, roles)
	if err != nil {
		return zero, nil, err
	}
	effects = append(effects, roleEffects...)
	current, err := s.core.organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, after, limit)
	if err != nil {
		return zero, nil, providerError(ctx, err)
	}
	if current.More != page.More || current.Next != page.Next || !slices.Equal(current.Entries, page.Entries) {
		return zero, nil, sso.ErrDirectoryReconciliation
	}
	if err := s.core.recheckDiscoveredGroupWithdrawalEntries(ctx, resolved, observed); err != nil {
		return zero, nil, err
	}
	if err := s.core.recheckSourcePassRetainedRoles(ctx, resolved, roles); err != nil {
		return zero, nil, err
	}
	epoch, err = source.ReadDirectorySourceEpoch(ctx, original)
	if err != nil || epoch != wantEpoch {
		return zero, nil, sso.ErrDirectoryReconciliation
	}
	next := before
	next.cursor = nil
	next.phase = directorySourcePassInventoryExhausted
	if page.More {
		next.phase = directorySourcePassRetainedGroups
		next.cursor, err = s.sealSourcePassRetainedGroupCursor(ctx, key, before, page.Next)
		if err != nil {
			return zero, nil, err
		}
	}
	if !validDirectorySourcePassAdvance(&before, next, s.core.scope.Clock.Now()) {
		clear(next.cursor)
		return zero, nil, sso.ErrDirectoryReconciliation
	}
	return next, effects, nil
}

const (
	directorySourcePassRetainedOrdinaryWithdrawal           = "retained-ordinary-withdrawal"
	directorySourcePassRetainedInactiveUserWithdrawal       = "retained-inactive-user-withdrawal"
	directorySourcePassRetainedAbsentInactiveUserWithdrawal = "retained-absent-inactive-user-withdrawal"
)

// directoryInactiveUserWithdrawal is the go-scim inactive-User fence profile a
// retained-lane child commits, if any.
type directoryInactiveUserWithdrawal uint8

const (
	directoryNoInactiveUserWithdrawal directoryInactiveUserWithdrawal = iota
	// directoryListedInactiveUserWithdrawal withdraws an edge the source still
	// lists to a User it deactivated or deleted.
	directoryListedInactiveUserWithdrawal
	// directoryAbsentInactiveUserWithdrawal withdraws an edge the source also
	// removed from a User it deactivated or deleted.
	directoryAbsentInactiveUserWithdrawal
)

// An absent edge withdraws under the active profile while the User stays
// explicitly active. An edge to a User the source deactivated or deleted
// withdraws whether the source still lists it or removed it too: IdPs do
// both, and the Users lane never withdraws a team grant. Each such edge has
// its own profile so the fence rechecks the exact edge. Unproven edges and
// other states select nothing.
func directorySourcePassRetainedGroupWithdrawalProfile(state directoryRetainedMemberSourceObservation) (string, bool) {
	inactive := state.user.State == scimpostgres.DirectoryMembershipUserInactive || state.user.State == scimpostgres.DirectoryMembershipUserDeleted
	switch {
	case state.edge == scimpostgres.DirectoryGroupEdgeAbsent && state.user.State == scimpostgres.DirectoryMembershipUserActive:
		return directorySourcePassRetainedOrdinaryWithdrawal, true
	case state.edge == scimpostgres.DirectoryGroupEdgeInactiveUser && inactive:
		return directorySourcePassRetainedInactiveUserWithdrawal, true
	case state.edge == scimpostgres.DirectoryGroupEdgeAbsent && inactive:
		return directorySourcePassRetainedAbsentInactiveUserWithdrawal, true
	default:
		return "", false
	}
}

// directorySourcePassRetainedInactiveUserProfile maps a selected ordinary or
// role profile to its fence profile.
func directorySourcePassRetainedInactiveUserProfile(profile string) directoryInactiveUserWithdrawal {
	switch profile {
	case directorySourcePassRetainedInactiveUserWithdrawal, directorySourcePassRetainedRoleInactiveUserWithdrawal:
		return directoryListedInactiveUserWithdrawal
	case directorySourcePassRetainedAbsentInactiveUserWithdrawal, directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal:
		return directoryAbsentInactiveUserWithdrawal
	default:
		return directoryNoInactiveUserWithdrawal
	}
}

// A held retained-lane child carries its selected profile only in its
// deterministic command ID, so recovery of the same original always rebuilds
// the same fence profile. Any other ID is not a retained-lane child.
func (p *directorySyncChild) retainedInactiveUserWithdrawal(member scimorganization.DirectoryMembershipIntent) (directoryInactiveUserWithdrawal, error) {
	return p.retainedChildProfile(member, "", directorySourcePassRetainedOrdinaryWithdrawal,
		directorySourcePassRetainedInactiveUserWithdrawal, directorySourcePassRetainedAbsentInactiveUserWithdrawal)
}

func (p *directorySyncChild) retainedChildProfile(member scimorganization.DirectoryMembershipIntent, roleID organization.ID, profiles ...string) (directoryInactiveUserWithdrawal, error) {
	hold := p.sourcePassHold
	if hold == nil || hold.originalVersion == 0 {
		return directoryNoInactiveUserWithdrawal, sso.ErrDirectoryReconciliation
	}
	key := directorySourcePassGeneration{scope: p.admission.bindings.Scope, generation: p.generation}
	key.generation.Version = hold.originalVersion
	for _, profile := range profiles {
		id, err := directorySourcePassGroupChildCommandID(key, profile, member, roleID)
		if err != nil {
			return directoryNoInactiveUserWithdrawal, err
		}
		if id == member.CommandID {
			return directorySourcePassRetainedInactiveUserProfile(profile), nil
		}
	}
	return directoryNoInactiveUserWithdrawal, sso.ErrDirectoryReconciliation
}
