package postgres

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// ApplyDiscoveredGroupWithdrawal withdraws at most one ordinary attributed
// Group contribution for an explicitly active User whose exact direct edge is
// currently absent. It accepts no Group, User, delta, command or generation ID.
// Install the retained-member inventory prerequisites and mixed custody first.
// Limit is 1..128 and bounds all retained parents, including unselected roles.
// Legacy attribution, stale source incarnations, mapping/link mismatch, unknown
// activity and over-budget inventory grant no withdrawal authority.
//
// Both existing mixed Apply and retained-member inventory inspection permissions
// are required, with their earliest original deadline. Fresh exact-edge Work and
// its final fence, not a drift classification, authorize the single effect.
// The native SCIM unique local-User link and the exact organization parent keep
// this contribution distinct from other source grants and local membership.
// No role, organization membership or global User is withdrawn.
//
// The existing owner seals and adopts the exact original before child effects.
// Retry with the same provider to recover pending work before any inventory read,
// even with a smaller limit. Cancellation cannot start work or discard an unknown
// original. No candidate returns ErrDirectoryReconciliation without progress;
// this operation neither finishes the generation nor establishes convergence.
func (s *DirectoryMixedSyncService) ApplyDiscoveredGroupWithdrawal(ctx context.Context, provider sso.ProviderID, limit uint16) (sso.DirectoryApplyResult, error) {
	if s == nil || s.core == nil || s.custody == nil || limit == 0 || limit > maximumDirectoryGroupDriftBatch {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	selected, err := s.WithMemberSourceProvenance()
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	selected.core.config.ApplyAuthorization = directoryDiscoveredGroupWithdrawalAuthorization{original: s.core.config.ApplyAuthorization}
	return selected.applyDiscoveredWithdrawal(ctx, provider, scim.SnapshotBudget{Resources: 1, Bytes: 1},
		func(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, _ scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error) {
			return selected.readDiscoveredGroupWithdrawal(ctx, batch, resolved, limit)
		})
}

// Keep enumeration admission inside the existing authorization lifetime. A
// second independent admission must not renew the mixed operation's deadline.
type directoryDiscoveredGroupWithdrawalAuthorization struct {
	original DirectorySyncGroupAuthorization
}

func (a directoryDiscoveredGroupWithdrawalAuthorization) ObserveDirectoryGroupAuthorization(ctx context.Context, decision authorization.DecisionContext, epoch uint64) (ProviderUpdateAuthorizationEvidence, error) {
	evidence, err := a.original.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), epoch)
	if err != nil {
		return ProviderUpdateAuthorizationEvidence{}, err
	}
	inspection := decision.Clone()
	inspection.Request.Action = directoryRetainedMemberInventoryDriftAction
	read, err := a.original.ObserveDirectoryGroupAuthorization(ctx, inspection.Clone(), epoch)
	if err != nil {
		return ProviderUpdateAuthorizationEvidence{}, err
	}
	if !reflect.DeepEqual(read.Context, inspection) || read.Decision.Outcome != authorization.Allow ||
		read.Decision.Revision != inspection.PolicyRevision || read.ActorAuthorizationVersion != epoch {
		return ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
	}
	if read.ValidUntil.Before(evidence.ValidUntil) {
		evidence.ValidUntil = read.ValidUntil
	}
	return evidence, nil
}

func (s *DirectoryMixedSyncService) readDiscoveredGroupWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, limit uint16) (directoryDiscoveredWithdrawalSelection, error) {
	var selection directoryDiscoveredWithdrawalSelection
	core, generation := s.core, resolved.stored.current
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
		ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
		SourceGeneration: generation.ProviderVersion, MappingVersion: batch.MappingVersion}
	first, err := core.organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, limit)
	if err != nil {
		return selection, providerError(ctx, err)
	}
	observed, err := s.observeDiscoveredGroupWithdrawalEntries(ctx, batch, resolved, first.Entries)
	if err != nil {
		return selection, err
	}
	selection.recheck = func(ctx context.Context) error {
		current, err := core.organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, limit)
		if err != nil {
			return providerError(ctx, err)
		}
		if current.Complete != first.Complete || !slices.Equal(current.Entries, first.Entries) {
			return sso.ErrDirectoryReconciliation
		}
		return core.recheckDiscoveredGroupWithdrawalEntries(ctx, resolved, observed)
	}
	if !first.Complete {
		return selection, nil
	}
	selected, err := s.prepareDiscoveredGroupWithdrawal(ctx, batch, resolved, observed)
	selected.recheck = selection.recheck
	return selected, err
}

type directoryDiscoveredGroupWithdrawalEntries struct {
	members []organizationpg.DirectoryTeamMemberInventoryEntry
	mapped  []bool
	intents []scimorganization.DirectoryMixedBatch
	states  []directoryRetainedMemberSourceObservation
	locals  []directoryDriftProjection
}

func (s *DirectoryMixedSyncService) observeDiscoveredGroupWithdrawalEntries(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, entries []organizationpg.DirectoryTeamMemberInventoryEntry) (directoryDiscoveredGroupWithdrawalEntries, error) {
	core, generation := s.core, resolved.stored.current
	members := directoryRetainedMemberEntries(entries)
	mapped := make([]bool, len(members))
	intents := make([]scimorganization.DirectoryMixedBatch, len(members))
	var err error
	for i, member := range members {
		intents[i], mapped[i], err = s.mapDiscoveredGroupWithdrawal(batch, member, generation.ProviderVersion, resolved.admission.bindings.ConnectionVersion)
		if err != nil {
			return directoryDiscoveredGroupWithdrawalEntries{}, err
		}
	}
	states, err := core.readDirectoryRetainedMemberSources(ctx, resolved.admission.source, members, mapped)
	if err != nil {
		return directoryDiscoveredGroupWithdrawalEntries{}, err
	}
	locals, err := core.readDirectoryRetainedMemberTargets(ctx, members, states)
	if err != nil {
		return directoryDiscoveredGroupWithdrawalEntries{}, err
	}
	return directoryDiscoveredGroupWithdrawalEntries{members: members, mapped: mapped, intents: intents, states: states, locals: locals}, nil
}

func (s *DirectoryGroupSyncService) recheckDiscoveredGroupWithdrawalEntries(ctx context.Context, resolved directoryGroupResolution, observed directoryDiscoveredGroupWithdrawalEntries) error {
	currentStates, err := s.readDirectoryRetainedMemberSources(ctx, resolved.admission.source, observed.members, observed.mapped)
	if err != nil {
		return err
	}
	currentLocals, err := s.readDirectoryRetainedMemberTargets(ctx, observed.members, currentStates)
	if err != nil {
		return err
	}
	if !slices.Equal(observed.states, currentStates) || !slices.Equal(observed.locals, currentLocals) {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}

func (s *DirectoryMixedSyncService) prepareDiscoveredGroupWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, observed directoryDiscoveredGroupWithdrawalEntries) (directoryDiscoveredWithdrawalSelection, error) {
	var selection directoryDiscoveredWithdrawalSelection
	core, generation := s.core, resolved.stored.current
	for i, member := range observed.members {
		local := observed.locals[i]
		if !observed.mapped[i] || observed.states[i].edge != scimpostgres.DirectoryGroupEdgeAbsent || observed.states[i].user.State != scimpostgres.DirectoryMembershipUserActive ||
			!local.observed || !local.membership.Source || local.membership.Version != member.Parent.Version || local.membership.MemberVersion != member.Parent.MemberVersion {
			continue
		}
		intent := observed.intents[i]
		var err error
		selection.base, err = core.prepareProfileBatch(ctx, generation.ID, intent.Source, &resolved, true, func(commitment [32]byte) [32]byte {
			commitment = directoryMixedCommitment(commitment, intent.Children)
			if s.activeGroupWithdrawal {
				return directoryDiscoveredGroupWithdrawalCommitment(commitment)
			}
			return commitment
		})
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		selection.target = organizationpg.DirectoryMembershipSource{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
			ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
			ResourceID: member.Source.MemberResourceID, UserID: member.Parent.Scope.UserID}
		selection.attribution, err = core.organizations.ObserveDirectoryMembershipAttribution(ctx, selection.target)
		return selection, providerError(ctx, err)
	}
	return selection, nil
}

func (s *DirectoryMixedSyncService) mapDiscoveredGroupWithdrawal(batch sso.DirectoryDeltaBatch, entry organizationpg.DirectoryTeamMemberInventoryEntry, providerVersion, connectionVersion uint64) (scimorganization.DirectoryMixedBatch, bool, error) {
	parent, source := entry.Parent, entry.Source
	if !parent.Active || parent.RetainedGrantVersion != 0 || parent.Version == 0 || parent.MemberVersion == 0 || source.Scope != parent.Scope ||
		source.ProviderVersion != providerVersion || source.MappingVersion != batch.MappingVersion || source.ConnectionVersion != connectionVersion ||
		providerVersion == 0 || connectionVersion == 0 {
		return scimorganization.DirectoryMixedBatch{}, false, nil
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return scimorganization.DirectoryMixedBatch{}, false, sso.ErrUnavailable
	}
	delta, err := sso.NewDirectoryGroupMembershipDelta(id, string(parent.Scope.GroupID), string(source.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		return scimorganization.DirectoryMixedBatch{}, false, nil
	}
	selected := batch
	selected.Deltas = []sso.DirectoryDelta{delta}
	mapped, err := s.mapping.MapDirectoryMixedDelta(selected)
	if errors.Is(err, scimorganization.ErrMappingDenied) {
		return scimorganization.DirectoryMixedBatch{}, false, nil
	}
	if err != nil || len(mapped.Children) != 1 {
		return scimorganization.DirectoryMixedBatch{}, false, sso.ErrForbidden
	}
	member, ordinary := mapped.Children[0].Membership()
	matches := ordinary && member.Action == sso.DirectoryMembershipRemove && member.GroupID == string(parent.Scope.GroupID) &&
		member.MemberID == string(source.MemberResourceID) && member.UserID == parent.Scope.UserID && member.TeamID == parent.Scope.TeamID &&
		parent.Scope.TenantID == batch.TenantID && parent.Scope.OrganizationID == batch.OrganizationID &&
		parent.Scope.ProviderID == organization.ID(batch.ProviderID) && parent.Scope.ConnectionID == organization.ID(batch.ConnectionID)
	return mapped, matches, nil
}

func isDiscoveredWithdrawalIntent(intent scimorganization.DirectoryMixedIntent) bool {
	if user, ok := intent.User(); ok {
		return user.Action == scimorganization.DirectoryUserWithdrawInactive || user.Action == scimorganization.DirectoryUserWithdrawDeleted
	}
	if role, ok := intent.Role(); ok {
		return role.Membership.Action == sso.DirectoryMembershipRemove
	}
	member, ok := intent.Membership()
	return ok && member.Action == sso.DirectoryMembershipRemove
}

func (p *directorySyncChild) isDiscoveredWithdrawalChild() bool {
	if p.user != nil {
		return p.operation() == sso.DirectoryUserDeprovisionOperation()
	}
	if p.edge.Present || len(p.batch.Deltas) != 1 {
		return false
	}
	if p.role == nil && !p.memberSourceProvenanceSelected() {
		return false
	}
	member, err := p.batch.Deltas[0].GroupMembership()
	if p.role != nil && (p.role.source.Scope.GroupID != organization.ID(p.edge.GroupID) || p.role.source.MemberResourceID != organization.ID(p.edge.UserID)) {
		return false
	}
	return err == nil && member.Action == sso.DirectoryMembershipRemove && member.CommandID == p.binding.CommandID &&
		member.GroupID == p.edge.GroupID && member.MemberID == p.edge.UserID && p.edge.GroupID != "" && p.edge.UserID != ""
}

// inactiveUser is the retained-lane profile for an edge, listed or absent, to
// a User the source deactivated or deleted; none requires an absent edge to an
// explicitly active User.
func (s *DirectoryMixedSyncService) recheckDiscoveredGroupWithdrawalChildProfile(ctx context.Context, base *directorySyncChild, member scimorganization.DirectoryMembershipIntent, inactiveUser directoryInactiveUserWithdrawal) error {
	// SCIM's installed Users schema uniquely binds a local User within the
	// exact connection (UsersMigrationSource). These owner reads and the
	// locked RequireDirectoryGroupEdge/AtCommit fences retain that identity;
	// last-writer provenance or UnexpectedSourceGrant alone cannot establish it.
	edges, err := s.core.config.Source.ReadDirectoryGroupEdgeStates(ctx, base.admission.source, []scimpostgres.DirectoryGroupRoleEdge{{
		GroupID: member.GroupID, MemberResourceID: member.MemberID, UserID: member.UserID}})
	if err != nil {
		return providerError(ctx, err)
	}
	users, err := s.core.config.Source.ReadDirectoryUserStates(ctx, base.admission.source, []scimpostgres.DirectoryUserTarget{{ResourceID: member.MemberID, UserID: member.UserID}})
	if err != nil {
		return providerError(ctx, err)
	}
	if len(edges) != 1 || len(users) != 1 {
		return sso.ErrDirectoryReconciliation
	}
	profile, selected := directorySourcePassRetainedGroupWithdrawalProfile(directoryRetainedMemberSourceObservation{edge: edges[0], user: users[0]})
	if !selected || directorySourcePassRetainedInactiveUserProfile(profile) != inactiveUser {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}
