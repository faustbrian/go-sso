package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// WithSCIMSourcePassGroupWithdrawal selects a new native pass that also checks
// retained Group contributions after the positive inventories. Install
// DirectorySyncSourcePassGroupWithdrawalMigrationSource first. A connection
// with role-bearing Group mappings must also install go-organization's
// DirectoryTeamRoleSuccessorMigrationSource: each role withdrawal records its
// organization successor and fails without that history. Selection is
// retained atomically by Start, cannot be added to an existing generation and
// survives worker reconstruction without selecting this method again.
//
// Retained parents are candidates only. Removal additionally requires current
// exact member provenance and one of three source states:
//   - an ordinary Group's absent direct edge to an explicitly active User;
//   - a direct edge the Group still lists to a User the source deactivated or
//     deleted; or
//   - an absent direct edge to a User the source deactivated or deleted.
//
// The last two withdraw this connection's team grant and, for a role-bearing
// Group, its team role.
//
// Each withdrawal is fenced by the matching go-scim selector, so it commits
// only while that source state holds. Local and other-source permissions are
// preserved. Exhaustion is not a directory snapshot or full-directory equality
// claim. The original source epoch, read start and cutoff remain
// authoritative throughout the pass.
func (s *DirectorySyncService) WithSCIMSourcePassGroupWithdrawal(source *scimpostgres.GroupsService) (*DirectorySyncService, error) {
	selected, err := s.WithSCIMSourcePass(source)
	if err != nil {
		return nil, err
	}
	selected.scimSourcePassGroupWithdrawal = true
	return selected, nil
}

const (
	directorySourcePassWithdrawalUsersStart  directorySourcePassPhase = "users-start-withdrawal"
	directorySourcePassWithdrawalUsers       directorySourcePassPhase = "users-withdrawal"
	directorySourcePassWithdrawalGroupsStart directorySourcePassPhase = "groups-start-withdrawal"
	directorySourcePassWithdrawalGroups      directorySourcePassPhase = "groups-withdrawal"
	directorySourcePassRetainedGroupsStart   directorySourcePassPhase = "retained-groups-start"
	directorySourcePassRetainedGroups        directorySourcePassPhase = "retained-groups"
)

// Distinct positive lane names carry the immutable selection; no second flag,
// progress store or mutable service configuration owns the generation profile.
func (p directorySourcePassPhase) nativeLane() directorySourcePassPhase {
	switch p {
	case directorySourcePassWithdrawalUsersStart:
		return directorySourcePassUsersStart
	case directorySourcePassWithdrawalUsers:
		return directorySourcePassUsers
	case directorySourcePassWithdrawalGroupsStart:
		return directorySourcePassGroupsStart
	case directorySourcePassWithdrawalGroups:
		return directorySourcePassGroups
	default:
		return p
	}
}

func (p directorySourcePassPhase) withGroupWithdrawal() bool {
	return p.nativeLane() != p || p == directorySourcePassRetainedGroupsStart || p == directorySourcePassRetainedGroups
}

func directorySourcePassNextLane(before directorySourcePassPhase, next directorySourcePassPhase) directorySourcePassPhase {
	if !before.withGroupWithdrawal() {
		return next
	}
	switch next {
	case directorySourcePassUsers:
		return directorySourcePassWithdrawalUsers
	case directorySourcePassGroupsStart:
		return directorySourcePassWithdrawalGroupsStart
	case directorySourcePassGroups:
		return directorySourcePassWithdrawalGroups
	case directorySourcePassInventoryExhausted:
		return directorySourcePassRetainedGroupsStart
	default:
		return next
	}
}

func validDirectorySourcePassProfileAdvance(before, next directorySourcePassPhase) bool {
	if before == directorySourcePassRetainedGroupsStart || before == directorySourcePassRetainedGroups {
		return next == directorySourcePassRetainedGroups || next == directorySourcePassInventoryExhausted
	}
	if before.withGroupWithdrawal() != next.withGroupWithdrawal() {
		return false
	}
	return next != directorySourcePassRetainedGroupsStart || before.nativeLane() == directorySourcePassGroupsStart || before.nativeLane() == directorySourcePassGroups
}

func (s *DirectoryMixedSyncService) sourcePassSelectedProfile(phase directorySourcePassPhase) (*DirectoryMixedSyncService, error) {
	if !phase.withGroupWithdrawal() {
		return s, nil
	}
	selected, err := s.WithMemberSourceProvenance()
	if err != nil {
		return nil, err
	}
	if phase == directorySourcePassRetainedGroupsStart || phase == directorySourcePassRetainedGroups {
		selected.activeGroupWithdrawal = true
		selected.discoveredWithdrawal = true
		selected.core.config.ApplyAuthorization = directorySourcePassGroupWithdrawalAuthorization{original: s.core.config.ApplyAuthorization}
	}
	if selected.activeRoleWithdrawal {
		return nil, sso.ErrForbidden
	}
	return selected, nil
}

type directorySourcePassGroupWithdrawalAuthorization struct {
	original DirectorySyncGroupAuthorization
}

// Only the incumbent mixed-batch applyDecision owns retained inspection's
// resource and mapping attributes. Advance admission/recovery has a different
// resource contract and must not be renamed into an inventory decision.
// authorizeBatchAgainstSource supplies the original source actor and epoch;
// its existing wrapper preserves the earlier inspection deadline, which the
// selector and held-original admission also intersect with Advance's cutoff.
func (a directorySourcePassGroupWithdrawalAuthorization) ObserveDirectoryGroupAuthorization(ctx context.Context,
	decision authorization.DecisionContext, epoch uint64) (ProviderUpdateAuthorizationEvidence, error) {
	if decision.Request.Action != directoryMixedApplyAction {
		return a.original.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), epoch)
	}
	return (directoryDiscoveredGroupWithdrawalAuthorization{original: a.original}).ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), epoch)
}
