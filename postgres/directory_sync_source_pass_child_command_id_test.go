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
	for _, tc := range []struct {
		constant, profile, role string
		action                  sso.DirectoryMembershipAction
		want                    identity.CommandID
	}{
		// The positive lanes add an ordinary membership or a team role.
		{"membership", "membership", "", sso.DirectoryMembershipAdd, "iDqAcjlpOJ3v8yVrEU6OvQ"},
		{"role", "role", "reader", sso.DirectoryMembershipAdd, "N-s8EulmX_y8mGIDF0Xksw"},
		{"candidate", "candidate", "", sso.DirectoryMembershipRemove, "U9QGJmmoPzKgZ176_zUz7A"},
		{directorySourcePassRetainedOrdinaryWithdrawal, "retained-ordinary-withdrawal", "", sso.DirectoryMembershipRemove, "5KSUcFuyVQvrJN8JX_BPkA"},
		{directorySourcePassRetainedInactiveUserWithdrawal, "retained-inactive-user-withdrawal", "", sso.DirectoryMembershipRemove, "Yt3LIxDeDxOqxxWqc0Fy5Q"},
		{directorySourcePassRetainedAbsentInactiveUserWithdrawal, "retained-absent-inactive-user-withdrawal", "", sso.DirectoryMembershipRemove, "U-Vn4TOZz-VLGxSj-MrXZQ"},
		{directorySourcePassRetainedRoleInactiveUserWithdrawal, "retained-role-inactive-user-withdrawal", "reader", sso.DirectoryMembershipRemove, "uC0CiwEoJIy-PFjMZDjMlw"},
		{directorySourcePassRetainedRoleAbsentInactiveUserWithdrawal, "retained-role-absent-inactive-user-withdrawal", "reader", sso.DirectoryMembershipRemove, "HLHIpNaVbFuGtGA5SRAvOw"},
	} {
		member := scimorganization.DirectoryMembershipIntent{GroupID: "group-a", MemberID: "member-a", UserID: "user-a", TeamID: "team-a", Action: tc.action}
		if tc.constant != tc.profile {
			t.Fatal("profile name changed", tc.constant, tc.profile)
		}
		got, err := directorySourcePassGroupChildCommandID(key, tc.profile, member, organization.ID(tc.role))
		if err != nil || got != tc.want {
			t.Errorf("%s: child command ID %q, want %q (%v)", tc.profile, got, tc.want, err)
		}
	}
}
