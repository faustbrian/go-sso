package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

// A held source-pass child carries its profile only in its deterministic
// command ID, and recovery rebuilds that ID from the original page. Any change
// to the framing or to a profile name would strand held pages written by an
// earlier version, so every profile's ID for a fixed key is pinned here.
func TestDirectorySourcePassGroupChildCommandIDGolden(t *testing.T) {
	key := directorySourcePassGeneration{
		scope:      scim.Scope{TenantID: "tenant-a", OrganizationID: "organization-a", ProviderID: "provider-a", ConnectionID: "connection-a"},
		generation: DirectorySyncGeneration{ID: identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ"), Version: 7, MappingVersion: 3},
	}
	member := scimorganization.DirectoryMembershipIntent{GroupID: "group-a", MemberID: "member-a", UserID: "user-a", TeamID: "team-a", Action: sso.DirectoryMembershipRemove}
	for _, tc := range []struct {
		constant, profile, role string
		want                    identity.CommandID
	}{
		{"candidate", "candidate", "", "U9QGJmmoPzKgZ176_zUz7A"},
		{directorySourcePassRetainedOrdinaryWithdrawal, "retained-ordinary-withdrawal", "", "5KSUcFuyVQvrJN8JX_BPkA"},
		{directorySourcePassRetainedInactiveUserWithdrawal, "retained-inactive-user-withdrawal", "", "Yt3LIxDeDxOqxxWqc0Fy5Q"},
		{directorySourcePassRetainedAbsentInactiveUserWithdrawal, "retained-absent-inactive-user-withdrawal", "", "U-Vn4TOZz-VLGxSj-MrXZQ"},
		{directorySourcePassRetainedRoleInactiveUserWithdrawal, "retained-role-inactive-user-withdrawal", "reader", "uC0CiwEoJIy-PFjMZDjMlw"},
		{directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal, "retained-role-absent-inactive-user-withdrawal", "reader", "HLHIpNaVbFuGtGA5SRAvOw"},
	} {
		if tc.constant != tc.profile {
			t.Fatal("profile name changed", tc.constant, tc.profile)
		}
		got, err := directorySourcePassGroupChildCommandID(key, tc.profile, member, organization.ID(tc.role))
		if err != nil || got != tc.want {
			t.Errorf("%s: child command ID %q, want %q (%v)", tc.profile, got, tc.want, err)
		}
	}
}
