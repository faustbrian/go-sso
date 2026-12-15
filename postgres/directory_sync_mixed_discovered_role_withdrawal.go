package postgres

import (
	"context"
	"crypto/sha256"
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

// ApplyDiscoveredRoleWithdrawal withdraws at most one exact retained role-backed
// Group contribution for an explicitly active canonical User whose direct SCIM
// edge is explicitly absent. It accepts no User, role, delta or command identity.
// Limit is 1..128 and bounds all retained parents before role selection.
// Install retained-role inventory prerequisites and mixed custody first.
//
// Both mixed Apply and retained-role inventory inspection authorization are
// required under their earliest original deadline. Incomplete inventory, stale
// attribution, unknown activity and mapping mismatch grant no removal authority.
// The role child's existing current-source and final Work fences own the effect;
// sibling sources, other roles, local membership and the User are unchanged.
//
// The exact original is sealed and adopted before child effects. Retry with the
// same provider to recover pending work before discovery, even at a smaller
// limit. Cancellation cannot start work or discard an unknown original. No
// candidate returns ErrDirectoryReconciliation without advancing the checkpoint.
// This does not finish a generation or establish connection-wide convergence.
func (s *DirectoryMixedSyncService) ApplyDiscoveredRoleWithdrawal(ctx context.Context, provider sso.ProviderID, limit uint16) (sso.DirectoryApplyResult, error) {
	if s == nil || s.core == nil || s.custody == nil || limit == 0 || limit > maximumDirectoryGroupDriftBatch {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	selected, core := *s, *s.core
	selected.core = &core
	selected.activeRoleWithdrawal = true
	core.config.ApplyAuthorization = directoryDiscoveredRoleWithdrawalAuthorization{original: s.core.config.ApplyAuthorization}
	return selected.applyDiscoveredWithdrawal(ctx, provider, scim.SnapshotBudget{Resources: 1, Bytes: 1},
		func(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, _ scim.SnapshotBudget) (directoryDiscoveredWithdrawalSelection, error) {
			return selected.readDiscoveredRoleWithdrawal(ctx, batch, resolved, limit)
		})
}

type directoryDiscoveredRoleWithdrawalAuthorization struct {
	original DirectorySyncGroupAuthorization
}

func (a directoryDiscoveredRoleWithdrawalAuthorization) ObserveDirectoryGroupAuthorization(ctx context.Context, decision authorization.DecisionContext, epoch uint64) (ProviderUpdateAuthorizationEvidence, error) {
	evidence, err := a.original.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), epoch)
	if err != nil {
		return ProviderUpdateAuthorizationEvidence{}, err
	}
	inspection := decision.Clone()
	inspection.Request.Action = directoryRetainedRoleInventoryDriftAction
	read, err := a.original.ObserveDirectoryGroupAuthorization(ctx, inspection.Clone(), epoch)
	if err != nil {
		return ProviderUpdateAuthorizationEvidence{}, err
	}
	if !reflect.DeepEqual(read.Context, inspection) || read.Decision.Outcome != authorization.Allow ||
		read.Decision.Revision != inspection.PolicyRevision || read.ActorAuthorizationVersion != epoch {
		return ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
	}
	// Inventory admission must not renew the original mixed Apply lifetime.
	if read.ValidUntil.Before(evidence.ValidUntil) {
		evidence.ValidUntil = read.ValidUntil
	}
	return evidence, nil
}

func (s *DirectoryMixedSyncService) readDiscoveredRoleWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, limit uint16) (directoryDiscoveredWithdrawalSelection, error) {
	var selection directoryDiscoveredWithdrawalSelection
	core, generation := s.core, resolved.stored.current
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
		ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
		SourceGeneration: generation.ProviderVersion, MappingVersion: batch.MappingVersion}
	first, err := core.organizations.ObserveDirectoryTeamInventory(ctx, scope, limit)
	if err != nil {
		return selection, providerError(ctx, err)
	}
	observed, err := s.observeDiscoveredRoleWithdrawalEntries(ctx, batch, resolved, first.Entries)
	if err != nil {
		return selection, err
	}
	selection.recheck = func(ctx context.Context) error {
		current, err := core.organizations.ObserveDirectoryTeamInventory(ctx, scope, limit)
		if err != nil {
			return providerError(ctx, err)
		}
		if current.Complete != first.Complete || !slices.Equal(current.Entries, first.Entries) {
			return sso.ErrDirectoryReconciliation
		}
		return core.recheckDiscoveredRoleWithdrawalEntries(ctx, resolved, observed)
	}
	if !first.Complete {
		return selection, nil
	}
	selected, err := s.prepareDiscoveredRoleWithdrawal(ctx, batch, resolved, observed)
	selected.recheck = selection.recheck
	return selected, err
}

type directoryDiscoveredRoleWithdrawalEntries struct {
	roles   []organizationpg.DirectoryTeamInventoryEntry
	mapped  []bool
	intents []scimorganization.DirectoryMixedBatch
	states  []directoryRetainedRoleSourceObservation
	locals  []directoryRoleDriftAttribution
}

func (s *DirectoryMixedSyncService) observeDiscoveredRoleWithdrawalEntries(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, entries []organizationpg.DirectoryTeamInventoryEntry) (directoryDiscoveredRoleWithdrawalEntries, error) {
	core, generation := s.core, resolved.stored.current
	roles := directoryRetainedRoleEntries(entries)
	mapped := make([]bool, len(roles))
	intents := make([]scimorganization.DirectoryMixedBatch, len(roles))
	var err error
	for i, role := range roles {
		intents[i], mapped[i], err = s.mapDiscoveredRoleWithdrawal(batch, role, generation.ProviderVersion, resolved.admission.bindings.ConnectionVersion)
		if err != nil {
			return directoryDiscoveredRoleWithdrawalEntries{}, err
		}
	}
	reader := DirectoryGroupRoleSyncService{core: core}
	states, err := reader.readDirectoryRetainedRoleSources(ctx, resolved.admission.source, roles)
	if err != nil {
		return directoryDiscoveredRoleWithdrawalEntries{}, err
	}
	locals, err := core.readDiscoveredRoleWithdrawalTargets(ctx, roles, mapped, states)
	if err != nil {
		return directoryDiscoveredRoleWithdrawalEntries{}, err
	}
	return directoryDiscoveredRoleWithdrawalEntries{roles: roles, mapped: mapped, intents: intents, states: states, locals: locals}, nil
}

func (s *DirectoryGroupSyncService) recheckDiscoveredRoleWithdrawalEntries(ctx context.Context, resolved directoryGroupResolution, observed directoryDiscoveredRoleWithdrawalEntries) error {
	reader := DirectoryGroupRoleSyncService{core: s}
	currentStates, err := reader.readDirectoryRetainedRoleSources(ctx, resolved.admission.source, observed.roles)
	if err != nil {
		return err
	}
	currentLocals, err := s.readDiscoveredRoleWithdrawalTargets(ctx, observed.roles, observed.mapped, currentStates)
	if err != nil {
		return err
	}
	if !slices.Equal(observed.states, currentStates) || !slices.Equal(observed.locals, currentLocals) {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}

func (s *DirectoryMixedSyncService) prepareDiscoveredRoleWithdrawal(ctx context.Context, batch sso.DirectoryDeltaBatch, resolved directoryGroupResolution, observed directoryDiscoveredRoleWithdrawalEntries) (directoryDiscoveredWithdrawalSelection, error) {
	var selection directoryDiscoveredWithdrawalSelection
	core, generation := s.core, resolved.stored.current
	for i, role := range observed.roles {
		local := observed.locals[i]
		if !observed.mapped[i] || observed.states[i].edge != scimpostgres.DirectoryGroupEdgeAbsent || observed.states[i].user.State != scimpostgres.DirectoryMembershipUserActive ||
			!local.observed || !local.value.Membership.Source || local.value.Membership.Version != role.Version || local.value.Membership.MemberVersion != role.MemberVersion ||
			local.value.Retained != role.Retained || local.value.RetainedGrantVersion != role.RetainedGrantVersion || local.value.RetainedBindingVersion != role.RetainedBindingVersion {
			continue
		}
		intent := observed.intents[i]
		var err error
		selection.base, err = core.prepareProfileBatch(ctx, generation.ID, intent.Source, &resolved, true, func(commitment [32]byte) [32]byte {
			return directoryDiscoveredRoleWithdrawalCommitment(directoryMixedCommitment(commitment, intent.Children))
		})
		if err != nil {
			return directoryDiscoveredWithdrawalSelection{}, err
		}
		selection.target = organizationpg.DirectoryMembershipSource{TenantID: batch.TenantID, OrganizationID: batch.OrganizationID,
			ProviderID: organization.ID(batch.ProviderID), ConnectionID: organization.ID(batch.ConnectionID),
			ResourceID: role.Retained.MemberResourceID, UserID: role.Scope.UserID}
		selection.attribution, err = core.organizations.ObserveDirectoryMembershipAttribution(ctx, selection.target)
		return selection, providerError(ctx, err)
	}
	return selection, nil
}

func (s *DirectoryGroupSyncService) readDiscoveredRoleWithdrawalTargets(ctx context.Context, roles []organizationpg.DirectoryTeamInventoryEntry, mapped []bool, states []directoryRetainedRoleSourceObservation) ([]directoryRoleDriftAttribution, error) {
	locals := make([]directoryRoleDriftAttribution, len(roles))
	for i, role := range roles {
		if !mapped[i] || states[i].edge != scimpostgres.DirectoryGroupEdgeAbsent || states[i].user.State != scimpostgres.DirectoryMembershipUserActive {
			continue
		}
		local, err := s.readDirectoryRoleDriftProjection(ctx, role.Retained)
		if err != nil {
			return nil, err
		}
		locals[i] = local
	}
	return locals, nil
}

func (s *DirectoryMixedSyncService) mapDiscoveredRoleWithdrawal(batch sso.DirectoryDeltaBatch, parent organizationpg.DirectoryTeamInventoryEntry, providerVersion, connectionVersion uint64) (scimorganization.DirectoryMixedBatch, bool, error) {
	source := parent.Retained
	if !parent.Active || parent.Version == 0 || parent.MemberVersion == 0 || parent.RetainedGrantVersion != parent.Version || parent.RetainedBindingVersion == 0 || source.Scope != parent.Scope ||
		source.ProviderVersion != providerVersion || source.MappingVersion != batch.MappingVersion || source.ConnectionVersion != connectionVersion || providerVersion == 0 || connectionVersion == 0 {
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
	role, selectedRole := mapped.Children[0].Role()
	member := role.Membership
	matches := selectedRole && role.RoleID == source.RoleID && member.Action == sso.DirectoryMembershipRemove && member.GroupID == string(parent.Scope.GroupID) &&
		member.MemberID == string(source.MemberResourceID) && member.UserID == parent.Scope.UserID && member.TeamID == parent.Scope.TeamID &&
		parent.Scope.TenantID == batch.TenantID && parent.Scope.OrganizationID == batch.OrganizationID &&
		parent.Scope.ProviderID == organization.ID(batch.ProviderID) && parent.Scope.ConnectionID == organization.ID(batch.ConnectionID)
	return mapped, matches, nil
}

func directoryDiscoveredRoleWithdrawalCommitment(original [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("sso/postgres/directory-mixed-active-role-withdrawal/v1\x00"), original[:]...))
}

// The existing pending commitment is authenticated by the sealed original's
// AAD. Restore the stricter profile from that immutable pair, never from the
// entrypoint used to resume it. Plain legacy originals retain their bytes.
func (s *DirectoryMixedSyncService) restoreDiscoveredRoleWithdrawalProfile(batch sso.DirectoryDeltaBatch, retained [32]byte) (*DirectoryMixedSyncService, error) {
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
	selected.activeRoleWithdrawal = false
	if retained == commitment {
		return &selected, nil
	}
	if len(mapped.Children) != 1 || retained != directoryDiscoveredRoleWithdrawalCommitment(commitment) {
		return nil, sso.ErrForbidden
	}
	role, ok := mapped.Children[0].Role()
	if !ok || role.Membership.Action != sso.DirectoryMembershipRemove {
		return nil, sso.ErrForbidden
	}
	selected.activeRoleWithdrawal = true
	selected.discoveredWithdrawal = true
	core := *s.core
	if _, wrapped := core.config.ApplyAuthorization.(directoryDiscoveredRoleWithdrawalAuthorization); !wrapped {
		core.config.ApplyAuthorization = directoryDiscoveredRoleWithdrawalAuthorization{original: core.config.ApplyAuthorization}
	}
	selected.core = &core
	return &selected, nil
}
