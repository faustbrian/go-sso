package postgres

import (
	"testing"

	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

func TestDirectorySourcePassRetainedGroupWithdrawalProfile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edge    scimpostgres.DirectoryGroupEdgeState
		user    scimpostgres.DirectoryUserMembershipState
		profile string
	}{
		{"absent-active", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserActive, directorySourcePassRetainedOrdinaryWithdrawal},
		{"listed-inactive", scimpostgres.DirectoryGroupEdgeInactiveUser, scimpostgres.DirectoryMembershipUserInactive, directorySourcePassRetainedInactiveUserWithdrawal},
		{"listed-deleted", scimpostgres.DirectoryGroupEdgeInactiveUser, scimpostgres.DirectoryMembershipUserDeleted, directorySourcePassRetainedInactiveUserWithdrawal},
		{"present-active", scimpostgres.DirectoryGroupEdgePresent, scimpostgres.DirectoryMembershipUserActive, ""},
		{"absent-inactive", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserInactive, directorySourcePassRetainedAbsentInactiveUserWithdrawal},
		{"absent-deleted", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserDeleted, directorySourcePassRetainedAbsentInactiveUserWithdrawal},
		{"absent-unknown", scimpostgres.DirectoryGroupEdgeAbsent, 0, ""},
		{"listed-active", scimpostgres.DirectoryGroupEdgeInactiveUser, scimpostgres.DirectoryMembershipUserActive, ""},
		{"listed-unknown", scimpostgres.DirectoryGroupEdgeInactiveUser, 0, ""},
		{"unproven-inactive", scimpostgres.DirectoryGroupEdgeUnproven, scimpostgres.DirectoryMembershipUserInactive, ""},
		{"unproven-deleted", scimpostgres.DirectoryGroupEdgeUnproven, scimpostgres.DirectoryMembershipUserDeleted, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := directoryRetainedMemberSourceObservation{edge: tc.edge, user: scimpostgres.DirectoryUserObservation{State: tc.user}}
			profile, selected := directorySourcePassRetainedGroupWithdrawalProfile(state)
			if profile != tc.profile || selected != (tc.profile != "") {
				t.Fatal("retained Group edge selected the wrong withdrawal profile", profile, selected)
			}
		})
	}
}

func TestDirectorySourcePassRetainedRoleProfile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edge    scimpostgres.DirectoryGroupEdgeState
		user    scimpostgres.DirectoryUserMembershipState
		profile string
		fence   directoryInactiveUserWithdrawal
	}{
		{"listed-inactive", scimpostgres.DirectoryGroupEdgeInactiveUser, scimpostgres.DirectoryMembershipUserInactive, directorySourcePassRetainedRoleInactiveUserWithdrawal, directoryListedInactiveUserWithdrawal},
		{"listed-deleted", scimpostgres.DirectoryGroupEdgeInactiveUser, scimpostgres.DirectoryMembershipUserDeleted, directorySourcePassRetainedRoleInactiveUserWithdrawal, directoryListedInactiveUserWithdrawal},
		{"absent-inactive", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserInactive, directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal, directoryAbsentInactiveUserWithdrawal},
		{"absent-deleted", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserDeleted, directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal, directoryAbsentInactiveUserWithdrawal},
		// An absent edge to an active User stays ApplyDiscoveredRoleWithdrawal's.
		{"absent-active", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserActive, "", directoryNoInactiveUserWithdrawal},
		{"present-active", scimpostgres.DirectoryGroupEdgePresent, scimpostgres.DirectoryMembershipUserActive, "", directoryNoInactiveUserWithdrawal},
		{"unproven-deleted", scimpostgres.DirectoryGroupEdgeUnproven, scimpostgres.DirectoryMembershipUserDeleted, "", directoryNoInactiveUserWithdrawal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := directoryRetainedRoleSourceObservation{edge: tc.edge, user: scimpostgres.DirectoryUserObservation{State: tc.user}}
			profile, selected := directorySourcePassRetainedRoleProfile(state)
			if profile != tc.profile || selected != (tc.profile != "") || directorySourcePassRetainedInactiveUserProfile(profile) != tc.fence {
				t.Fatal("retained role edge selected the wrong withdrawal profile", profile, selected)
			}
		})
	}
	for profile, fence := range map[string]directoryInactiveUserWithdrawal{
		directorySourcePassRetainedOrdinaryWithdrawal:           directoryNoInactiveUserWithdrawal,
		directorySourcePassRetainedInactiveUserWithdrawal:       directoryListedInactiveUserWithdrawal,
		directorySourcePassRetainedAbsentInactiveUserWithdrawal: directoryAbsentInactiveUserWithdrawal,
	} {
		if got := directorySourcePassRetainedInactiveUserProfile(profile); got != fence {
			t.Fatal("ordinary profile mapped to the wrong fence", profile, got)
		}
	}
}
