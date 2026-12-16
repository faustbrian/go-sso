package postgres

import (
	"context"
	"slices"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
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
// each candidate still needs provenance, the mapped active User and exact absent
// direct edge, followed by the incumbent locked child fences before mutation.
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
	var effects []sso.DirectoryDelta
	for i, retained := range observed.members {
		local := observed.locals[i]
		if !observed.mapped[i] || observed.states[i].edge != scimpostgres.DirectoryGroupEdgeAbsent ||
			observed.states[i].user.State != scimpostgres.DirectoryMembershipUserActive || !local.observed ||
			!local.membership.Source || local.membership.Version != retained.Parent.Version || local.membership.MemberVersion != retained.Parent.MemberVersion {
			continue
		}
		member, ok := observed.intents[i].Children[0].Membership()
		if !ok || member.Action != sso.DirectoryMembershipRemove {
			return zero, nil, sso.ErrDirectoryReconciliation
		}
		id, err := directorySourcePassGroupChildCommandID(key, "retained-ordinary-withdrawal", member, "")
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
