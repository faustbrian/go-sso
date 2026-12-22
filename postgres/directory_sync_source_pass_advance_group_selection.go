package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"reflect"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// The caller supplies only the freshly selected original page and its native
// read lens, before any pending hold. key.Version is the original requested
// version. Admission, custody, provider fencing and atomic settlement stay with
// Advance; this selector performs no writes and cannot recover pending work.
func (s *DirectoryMixedSyncService) selectDirectorySourcePassGroupEffects(ctx context.Context, key directorySourcePassGeneration,
	before directorySourcePassFrontier, page scimpostgres.DirectoryGroupInventoryPage, reads directoryGroupInventoryPreviewReads,
	budget DirectoryGroupInventoryDriftPageBudget) ([]sso.DirectoryDelta, error) {
	if s == nil || s.core == nil || ctx == nil || reads == nil || !validDirectoryGroupInventoryPageBudget(budget) {
		return nil, sso.ErrInvalidInput
	}
	core, g := s.core, key.generation
	if key.scope.TenantID != core.scope.TenantID || key.scope.OrganizationID != core.scope.OrganizationID ||
		key.scope.ConnectionID != core.scope.ConnectionID || key.scope.ProviderID != string(g.Provider) ||
		g.State != DirectorySyncRunning || g.Mode != DirectorySyncApply || g.ProviderVersion == 0 || g.MappingVersion == 0 ||
		g.Checkpoint == ([32]byte{}) || !validDirectorySourcePassFrontier(before, core.scope.Clock.Now()) ||
		before.phase.nativeLane() != directorySourcePassGroupsStart && before.phase.nativeLane() != directorySourcePassGroups {
		return nil, sso.ErrDirectoryReconciliation
	}
	wantEpoch := scimpostgres.DirectorySourceEpoch{Scope: key.scope, ConnectionVersion: before.connectionVersion, Revision: before.epoch}
	if page.Epoch != wantEpoch || len(page.Groups) > budget.GroupBudget.Resources ||
		!page.Complete && page.Next == (scimpostgres.DirectoryGroupInventoryPageCursor{}) {
		return nil, sso.ErrDirectoryReconciliation
	}
	ctx, cancel := context.WithDeadline(ctx, before.validUntil)
	defer cancel()
	ids, err := directorySourcePassGroupUserIDs(page, budget.MaximumEdges)
	if err != nil {
		return nil, err
	}
	readUsers := func() (scimpostgres.DirectoryUserInventory, error) {
		if len(ids) == 0 {
			return scimpostgres.DirectoryUserInventory{Complete: true}, nil
		}
		users, err := reads.ReadUsersByResourceIDs(ctx, ids, budget.UserBudget)
		return users, providerError(ctx, err)
	}
	users, err := readUsers()
	if err != nil {
		return nil, err
	}
	mapped, err := s.mapDirectorySourcePassGroupPage(key, page, users, budget.MaximumEdges)
	if err != nil {
		return nil, err
	}
	targets, err := planDirectoryMixedDrift(mapped, directoryRoleProviderAuthority{version: g.ProviderVersion, mapping: g.MappingVersion}, before.connectionVersion)
	if err != nil {
		return nil, err
	}
	readSource := func() (directoryMixedDriftSource, error) {
		var source directoryMixedDriftSource
		if len(targets.edges) != 0 {
			states, err := reads.ReadGroupEdgeStates(ctx, targets.edges)
			if err != nil {
				return source, providerError(ctx, err)
			}
			if len(states) != len(targets.edges) {
				return source, sso.ErrDirectoryReconciliation
			}
			for _, state := range states {
				if state != scimpostgres.DirectoryGroupEdgePresent {
					return source, sso.ErrDirectoryReconciliation
				}
			}
			source.edges = states
		}
		return source, nil
	}
	firstSource, err := readSource()
	if err != nil {
		return nil, err
	}
	firstLocal, err := core.readMixedDriftLocal(ctx, targets, firstSource)
	if err != nil {
		return nil, err
	}
	currentSource, err := readSource()
	if err != nil {
		return nil, err
	}
	currentLocal, err := core.readMixedDriftLocal(ctx, targets, currentSource)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(firstSource.edges, currentSource.edges) || !slices.Equal(firstLocal, currentLocal) {
		return nil, sso.ErrDirectoryReconciliation
	}
	currentUsers, err := readUsers()
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(users, currentUsers) {
		return nil, sso.ErrDirectoryReconciliation
	}
	epoch, err := reads.ReadSourceEpoch(ctx)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if epoch != wantEpoch {
		return nil, sso.ErrDirectoryReconciliation
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reports, err := classifyDirectoryMixedDrift(targets, currentSource, currentLocal)
	if err != nil {
		return nil, err
	}
	return directorySourcePassGroupEffectDeltas(mapped, reports)
}

func directorySourcePassGroupUserIDs(page scimpostgres.DirectoryGroupInventoryPage, maximum int) ([]string, error) {
	if maximum < 1 || maximum > maximumDirectoryGroupDriftBatch {
		return nil, sso.ErrDirectoryReconciliation
	}
	var ids []string
	seen := make(map[string]bool)
	edges := 0
	for _, group := range page.Groups {
		if group.Deleted {
			continue
		}
		for _, member := range group.Members {
			// The positive selector cannot certify a nested or unknown profile as
			// an empty page. The preview-only planner deliberately omits those.
			if member.Type != "User" || member.ResourceID == "" {
				return nil, sso.ErrDirectoryReconciliation
			}
			edges++
			if edges > maximum {
				return nil, sso.ErrDirectoryReconciliation
			}
			if !seen[member.ResourceID] {
				seen[member.ResourceID] = true
				ids = append(ids, member.ResourceID)
			}
		}
	}
	return ids, nil
}

func (s *DirectoryMixedSyncService) mapDirectorySourcePassGroupPage(key directorySourcePassGeneration, page scimpostgres.DirectoryGroupInventoryPage,
	users scimpostgres.DirectoryUserInventory, maximum int) (scimorganization.DirectoryMixedBatch, error) {
	zero := scimorganization.DirectoryMixedBatch{}
	if _, err := directorySourcePassGroupUserIDs(page, maximum); err != nil || !users.Complete {
		return zero, sso.ErrDirectoryReconciliation
	}
	byID := make(map[string]scimpostgres.DirectoryUserInventoryEntry, len(users.Users))
	for _, user := range users.Users {
		if _, duplicate := byID[user.ResourceID]; duplicate {
			return zero, sso.ErrDirectoryReconciliation
		}
		byID[user.ResourceID] = user
	}
	g := key.generation
	batch := sso.DirectoryDeltaBatch{TenantID: key.scope.TenantID, OrganizationID: key.scope.OrganizationID, ProviderID: g.Provider,
		ConnectionID: key.scope.ConnectionID, Generation: g.Number, MappingVersion: g.MappingVersion, PredecessorCheckpoint: g.Checkpoint}
	for _, group := range page.Groups {
		if group.Deleted {
			continue
		}
		for _, reference := range group.Members {
			user, found := byID[reference.ResourceID]
			if !found || user.UserID == "" {
				return zero, sso.ErrDirectoryReconciliation
			}
			// A source that deactivates a User usually keeps it in its Groups,
			// and go-scim's User DELETE leaves a tombstoned User's references.
			// The Users lane deprovisions both, so the edge earns no positive
			// add; refusing it would stall the page on every retry. A member
			// whose tombstone expired is not found and is still refused, as
			// are unproven members.
			if user.State == scimpostgres.DirectoryMembershipUserInactive || user.State == scimpostgres.DirectoryMembershipUserDeleted {
				continue
			}
			if user.State != scimpostgres.DirectoryMembershipUserActive {
				return zero, sso.ErrDirectoryReconciliation
			}
			candidate := scimorganization.DirectoryMembershipIntent{GroupID: group.ResourceID, MemberID: reference.ResourceID, UserID: user.UserID, Action: sso.DirectoryMembershipAdd}
			id, err := directorySourcePassGroupChildCommandID(key, "candidate", candidate, "")
			if err != nil {
				return zero, err
			}
			delta, err := sso.NewDirectoryGroupMembershipDelta(id, group.ResourceID, reference.ResourceID, sso.DirectoryMembershipAdd)
			if err != nil {
				return zero, sso.ErrDirectoryReconciliation
			}
			one := batch
			one.Deltas = []sso.DirectoryDelta{delta}
			// The mixed owner exposes typed mapping, not its underlying ordinary
			// or role mapper. Do not invent a second policy to reuse the preview.
			mapped, err := s.mapping.MapDirectoryMixedDelta(one)
			if err != nil || len(mapped.Children) != 1 {
				return zero, sso.ErrDirectoryReconciliation
			}
			member, ordinary := mapped.Children[0].Membership()
			var roleID organization.ID
			profile := "membership"
			if !ordinary {
				role, ok := mapped.Children[0].Role()
				if !ok {
					return zero, sso.ErrDirectoryReconciliation
				}
				member, roleID, profile = role.Membership, role.RoleID, "role"
			}
			if member.UserID != user.UserID || member.GroupID != group.ResourceID || member.MemberID != reference.ResourceID || member.Action != sso.DirectoryMembershipAdd {
				return zero, sso.ErrDirectoryReconciliation
			}
			id, err = directorySourcePassGroupChildCommandID(key, profile, member, roleID)
			if err != nil {
				return zero, err
			}
			delta, err = sso.NewDirectoryGroupMembershipDelta(id, member.GroupID, member.MemberID, member.Action)
			if err != nil {
				return zero, sso.ErrDirectoryReconciliation
			}
			batch.Deltas = append(batch.Deltas, delta)
		}
	}
	if len(batch.Deltas) == 0 {
		return scimorganization.DirectoryMixedBatch{Source: batch}, nil
	}
	mapped, err := s.mapping.MapDirectoryMixedDelta(batch)
	if err != nil {
		return zero, sso.ErrDirectoryReconciliation
	}
	return mapped, nil
}

func directorySourcePassGroupChildCommandID(key directorySourcePassGeneration, profile string, member scimorganization.DirectoryMembershipIntent, role organization.ID) (identity.CommandID, error) {
	advance, err := directorySourcePassAdvanceCommandID(key.scope, key.generation.ID, key.generation.Version)
	if err != nil {
		return "", err
	}
	framed := []byte("sso/directory-source-pass-positive-group-child/v1\x00")
	for _, value := range []string{string(advance), strconv.FormatUint(key.generation.MappingVersion, 10), profile,
		member.GroupID, member.MemberID, string(member.UserID), string(member.TeamID), string(role), strconv.Itoa(int(member.Action))} {
		framed = binary.BigEndian.AppendUint64(framed, uint64(len(value)))
		framed = append(framed, value...)
	}
	defer clear(framed)
	digest := sha256.Sum256(framed)
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
}

func directorySourcePassGroupEffectDeltas(mapped scimorganization.DirectoryMixedBatch, reports []DirectoryMixedDrift) ([]sso.DirectoryDelta, error) {
	if len(reports) != len(mapped.Children) || len(reports) != len(mapped.Source.Deltas) {
		return nil, sso.ErrDirectoryReconciliation
	}
	var selected []sso.DirectoryDelta
	for i, child := range mapped.Children {
		report := reports[i]
		if _, ordinary := child.Membership(); ordinary {
			if report.Kind != DirectoryMixedDriftGroup {
				return nil, sso.ErrDirectoryReconciliation
			}
			switch report.Group.Kind {
			case scimorganization.DirectoryMembershipDriftMissingSourceGrant:
				selected = append(selected, mapped.Source.Deltas[i])
			case scimorganization.DirectoryMembershipDriftInSync:
			default:
				return nil, sso.ErrDirectoryReconciliation
			}
			continue
		}
		if _, role := child.Role(); !role || report.Kind != DirectoryMixedDriftRole {
			return nil, sso.ErrDirectoryReconciliation
		}
		switch report.Role.Kind {
		case DirectoryGroupRoleDriftMissing:
			selected = append(selected, mapped.Source.Deltas[i])
		case DirectoryGroupRoleDriftInSync:
		default:
			return nil, sso.ErrDirectoryReconciliation
		}
	}
	return selected, nil
}
