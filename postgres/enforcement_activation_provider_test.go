package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestEnforcementActivationRequiresExactProviderAndOriginalDeadline(t *testing.T) {
	now := time.Date(2026, time.November, 29, 4, 0, 0, 0, time.UTC)
	route := sso.DomainRouteBinding{
		ProviderID: "provider", ProviderVersion: 9, CredentialGeneration: 3,
		Proof: sso.DomainProofCheckpoint{Key: organization.DomainProofKey{
			TenantID: "tenant", OrganizationID: "owner", Domain: "sso.example.invalid",
		}},
		ObservedAt: now, ValidUntil: now.Add(20 * time.Second),
	}
	for _, tc := range []struct {
		name     string
		at       time.Time
		tenant   identity.TenantID
		owner    organization.ID
		provider sso.ProviderID
		want     bool
	}{
		{"exact", now, "tenant", "owner", "provider", true},
		{"unobserved", now.Add(-time.Nanosecond), "tenant", "owner", "provider", false},
		{"expired", route.ValidUntil, "tenant", "owner", "provider", false},
		{"foreign tenant", now, "other", "owner", "provider", false},
		{"foreign owner", now, "tenant", "other", "provider", false},
		{"different provider", now, "tenant", "owner", "other", false},
		{"no implicit choice", now, "tenant", "owner", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesEnforcementActivationRoute(route, tc.at, tc.tenant, tc.owner, tc.provider); got != tc.want {
				t.Fatalf("eligibility = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestEnforcementActivationRejectsMissingOriginalRecoveryObservations(t *testing.T) {
	if (enforcementRecoveryReadiness{}).matches(EnforcementAdminAdmission{}) {
		t.Fatal("unbound recovery readiness admitted activation")
	}
	if (enforcementRecoveryReadiness{issuer: &BreakGlassIssueService{}}).matches(EnforcementAdminAdmission{}) {
		t.Fatal("unconfigured recovery issuer admitted activation")
	}
}

func TestEnforcementActivationRetainsOnlyActualTOTPVersions(t *testing.T) {
	factorID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	factor := session.MFAAuthenticationSpec{Method: "totp", FactorID: string(factorID), EnrollmentVersion: 4, FactorAuthorityVersion: 7}
	owner, err := newEnforcementRecoveryOwner("human", factor)
	if err != nil || owner.user != "human" || owner.totp != string(factorID) || owner.enrollment != 4 || owner.authority != 7 {
		t.Fatal("exact original TOTP custody was not retained")
	}
	for _, invalid := range []session.MFAAuthenticationSpec{
		{Method: "otp", FactorID: string(factorID), EnrollmentVersion: 4, FactorAuthorityVersion: 7},
		{Method: "totp", FactorID: string(factorID), EnrollmentVersion: 4},
		{Method: "totp", FactorID: "not-canonical", EnrollmentVersion: 4, FactorAuthorityVersion: 7},
	} {
		if _, err := newEnforcementRecoveryOwner("human", invalid); err == nil {
			t.Fatal("unusable factor authorized recovery")
		}
	}
}

func TestEnforcementActivationLeavesVersionForEmergencyDisable(t *testing.T) {
	const maximum = ^uint64(0)
	if validEnforcementActivationPredecessor(0) || !validEnforcementActivationPredecessor(maximum-2) ||
		validEnforcementActivationPredecessor(maximum-1) || validEnforcementActivationPredecessor(maximum) {
		t.Fatal("activation did not reserve exactly one additional revision for recovery")
	}
}
