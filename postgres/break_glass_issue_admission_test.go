package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-clock/manual"
	"github.com/faustbrian/go-organization"
)

func TestBreakGlassIssueSelectsOwnerAndSeparatePermission(t *testing.T) {
	for _, tc := range []struct {
		purpose enforcementAdminPurpose
		role    organization.Role
		action  string
	}{
		{observeBreakGlassIssue, organization.RoleOwner, "org:sso-break-glass"},
		{observeBreakGlassIssue, organization.RoleAdministrator, ""},
		{observeBreakGlassIssue, organization.RoleMember, ""},
		{observeBreakGlassIssue, "", ""},
		{observeEnforcementUpdate, organization.RoleOwner, "org:sso-enforce"},
		{observeEnforcementUpdate, organization.RoleAdministrator, "org:sso-enforce"},
		{observeEnforcementUpdate, organization.RoleMember, ""},
		{0, organization.RoleOwner, ""},
		{255, organization.RoleOwner, ""},
	} {
		if got := tc.purpose.action(tc.role); string(got) != tc.action {
			t.Errorf("purpose=%d role=%q: action %q, want %q", tc.purpose, tc.role, got, tc.action)
		}
	}
}

func TestBreakGlassDisclosureKeepsTheOriginalLifetime(t *testing.T) {
	issued := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	expires := issued.Add(15 * time.Minute)
	for _, tc := range []struct {
		name string
		now  time.Time
		live bool
	}{
		{"unavailable clock", time.Time{}, false},
		{"before issuance", issued.Add(-time.Nanosecond), false},
		{"issued", issued, true},
		{"last instant", expires.Add(-time.Nanosecond), true},
		{"expiry", expires, false},
		{"later", expires.Add(time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custody := breakGlassDisclosure{issuedAt: issued, expiresAt: expires, clock: manual.NewFixed(tc.now)}
			if got := custody.live(); got != tc.live {
				t.Errorf("live = %t, want %t", got, tc.live)
			}
		})
	}
}
