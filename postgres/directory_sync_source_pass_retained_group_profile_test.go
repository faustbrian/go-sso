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
		{"absent-inactive", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserInactive, ""},
		{"absent-deleted", scimpostgres.DirectoryGroupEdgeAbsent, scimpostgres.DirectoryMembershipUserDeleted, ""},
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
