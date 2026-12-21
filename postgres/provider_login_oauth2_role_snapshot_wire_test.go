package postgres

import (
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func oauth2RoleWireFixture(t *testing.T) (*providerLoginCallbackPhase, providerLoginOAuth2RoleSnapshotWire, kernel.ProviderAccountAdmission) {
	t.Helper()
	selection, configured, transport, now := oauth2RolePolicyFixture(t)
	mapping, err := newProviderOAuth2RoleSnapshotMapping(selection, configured, transport, oauth2RolePolicyClock{now})
	if err != nil {
		t.Fatal(err)
	}
	member := organization.CredentialAuthorityObservation{TenantID: "tenant", OrganizationID: configured.OrganizationID, Version: 11, CredentialVersion: 2,
		Actor:         organization.Member{TenantID: "tenant", OrganizationID: configured.OrganizationID, UserID: "linked-member", Role: organization.RoleMember, Version: 3, AuthorizationVersion: 4, Active: true},
		ReadStartedAt: now.Add(-time.Second), VerifiedAt: now, ValidUntil: now.Add(8 * time.Second)}
	assertion := oauth2RolePolicyAssertion(t, selection, configured, now)
	observed, err := assertion.RoleSnapshot.Spec()
	if err != nil {
		t.Fatal(err)
	}
	wire := providerLoginOAuth2RoleSnapshotWire{Scope: organization.ProviderRoleGrantScope{TenantID: "tenant", OrganizationID: configured.OrganizationID,
		UserID: member.Actor.UserID, ProviderID: organization.ID(configured.ProviderID)}, MemberVersion: member.Actor.Version, MappingVersion: configured.MappingVersion,
		OriginalFlowStartedAt: now.Add(-2 * time.Second), RoleIDs: []organization.ID{"role-reader"}, Member: member, Generation: configured.ProviderVersion, ExpectedOrganizationVersion: 12,
		Evidence: providerLoginOAuth2RoleEvidenceWire{SnapshotUnixSeconds: observed.SnapshotUnixSeconds, ObservedAt: observed.ObservedAt,
			ValidUntil: observed.ValidUntil, ResourceValidUntil: observed.ResourceValidUntil, CallbackValidUntil: observed.CallbackValidUntil}}
	phase := &providerLoginCallbackPhase{providerLoginCallbackInvocation: providerLoginCallbackInvocation{
		service:  &ProviderLoginService{router: &ProviderRouter{config: ProviderRouterConfig{Clock: oauth2RolePolicyClock{now}}}},
		original: providerLoginStartInput{Started: wire.OriginalFlowStartedAt, Issuer: transport.Profile.Profile.Issuer},
		found: providerLoginCallbackLookup{Row: providerLoginRowIdentity{TenantID: "tenant", OrganizationID: string(configured.OrganizationID), ProviderID: string(configured.ProviderID),
			ProviderVersion: configured.ProviderVersion, MappingVersion: configured.MappingVersion}, ObservedAt: now},
		authority: providerLoginCallbackAuthority{organization: member}}, oauth2: &transport, oauthRoleMapping: &mapping}
	namespace, err := SSOOAuth2AccountProviderNamespace(configured.OrganizationID, configured.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	account := kernel.ProviderAccountAdmission{Account: identity.Account{TenantID: "tenant", UserID: member.Actor.UserID, ID: "linked-account", Provider: namespace,
		Issuer: phase.original.Issuer, Subject: assertion.ProviderSubject, Version: 1}, SocialLinkVersion: 1}
	return phase, wire, account
}

func TestOAuth2RoleSnapshotWireRestoresExactTypedSnapshotIntent(t *testing.T) {
	phase, wire, account := oauth2RoleWireFixture(t)
	update, field, err := phase.restoreOAuth2RoleSnapshot(&wire, account)
	if err != nil || field == nil || field.Name != "organization.sso-oauth2-provider-role-snapshot" || update.ExpectedOrganizationVersion() != 12 {
		t.Fatal("original selected wire did not restore its distinct existing owner", err)
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		t.Fatal("private snapshot wire cannot retain original scalars", err)
	}
	var restored providerLoginOAuth2RoleSnapshotWire
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	repeated, other, err := phase.restoreOAuth2RoleSnapshot(&restored, account)
	if err != nil || other == nil || string(other.Value.Bytes) != string(field.Value.Bytes) || repeated.ExpectedOrganizationVersion() != update.ExpectedOrganizationVersion() {
		t.Fatal("owned wire reconstruction changed original intent or successor", err)
	}
}

func TestOAuth2RoleSnapshotWireRejectsChangedScopeEvidenceAndGenerations(t *testing.T) {
	for name, change := range map[string]func(*providerLoginOAuth2RoleSnapshotWire){
		"member scope":        func(w *providerLoginOAuth2RoleSnapshotWire) { w.Scope.UserID = "other-member" },
		"provider scope":      func(w *providerLoginOAuth2RoleSnapshotWire) { w.Scope.ProviderID = "other-provider" },
		"provider generation": func(w *providerLoginOAuth2RoleSnapshotWire) { w.Generation++ },
		"mapping generation":  func(w *providerLoginOAuth2RoleSnapshotWire) { w.MappingVersion++ },
		"original flow": func(w *providerLoginOAuth2RoleSnapshotWire) {
			w.OriginalFlowStartedAt = w.OriginalFlowStartedAt.Add(time.Microsecond)
		},
		"member version":           func(w *providerLoginOAuth2RoleSnapshotWire) { w.MemberVersion++ },
		"organization predecessor": func(w *providerLoginOAuth2RoleSnapshotWire) { w.Member.Version++ },
		"credential predecessor":   func(w *providerLoginOAuth2RoleSnapshotWire) { w.Member.CredentialVersion++ },
		"unbound successor":        func(w *providerLoginOAuth2RoleSnapshotWire) { w.ExpectedOrganizationVersion += 2 },
		"unmapped role":            func(w *providerLoginOAuth2RoleSnapshotWire) { w.RoleIDs = []organization.ID{"unselected-role"} },
		"snapshot time":            func(w *providerLoginOAuth2RoleSnapshotWire) { w.Evidence.SnapshotUnixSeconds = "0" },
		"expired snapshot":         func(w *providerLoginOAuth2RoleSnapshotWire) { w.Evidence.ValidUntil = w.Evidence.ObservedAt },
	} {
		t.Run(name, func(t *testing.T) {
			phase, wire, account := oauth2RoleWireFixture(t)
			change(&wire)
			if _, field, err := phase.restoreOAuth2RoleSnapshot(&wire, account); err == nil || field != nil {
				t.Fatal("substituted selected intent became usable")
			}
		})
	}
}
