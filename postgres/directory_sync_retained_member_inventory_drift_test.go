package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func retainedMemberInventoryCase(t *testing.T) (sso.DirectoryDeltaBatch, scimorganization.DirectoryMapper, organizationpg.DirectoryTeamMemberInventoryEntry) {
	t.Helper()
	batch := sso.DirectoryDeltaBatch{TenantID: "tenant", OrganizationID: "org", ProviderID: "provider", ConnectionID: "connection", MappingVersion: 5}
	scope := organizationpg.DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "org", ProviderID: "provider", ConnectionID: "connection", GroupID: "AQEBAQEBAQEBAQEBAQEBAQ", TeamID: "team", UserID: "local-user"}
	member := organizationpg.DirectoryTeamMemberInventoryEntry{Parent: organizationpg.DirectoryTeamInventoryEntry{Scope: scope, Version: 11, MemberVersion: 13, Active: true},
		Source: organizationpg.DirectoryTeamMemberSource{Scope: scope, MemberResourceID: "AgICAgICAgICAgICAgICAg", ProviderVersion: 3, MappingVersion: 5, ConnectionVersion: 7}}
	mapper, err := scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: batch.ProviderID, ConnectionID: batch.ConnectionID, MappingVersion: 5,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: string(scope.GroupID), TeamID: scope.TeamID}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: string(member.Source.MemberResourceID), UserID: scope.UserID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return batch, mapper, member
}

func TestDirectoryRetainedMemberInventoryRejectsMissingService(t *testing.T) {
	var service *DirectoryGroupSyncService
	got, err := service.ObserveRetainedMemberInventoryDrift(t.Context(), DirectoryRetainedMemberInventoryDriftRequest{})
	if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(got, DirectoryRetainedMemberInventoryDrift{}) {
		t.Fatal("missing owner disclosed retained memberships", err)
	}
}

func TestDirectoryRetainedMemberInventoryKeepsLegacyAndInactiveButExcludesRoles(t *testing.T) {
	_, _, attributed := retainedMemberInventoryCase(t)
	legacy := attributed
	legacy.Source = organizationpg.DirectoryTeamMemberSource{}
	inactive := attributed
	inactive.Parent.Active = false
	role := attributed
	role.Parent.RetainedGrantVersion = 2
	got := directoryRetainedMemberEntries([]organizationpg.DirectoryTeamMemberInventoryEntry{legacy, role, attributed, inactive})
	if !reflect.DeepEqual(got, []organizationpg.DirectoryTeamMemberInventoryEntry{legacy, attributed, inactive}) {
		t.Fatal("legacy/inactive candidate was erased or role-only behavior changed")
	}
}

func TestDirectoryRetainedMemberInventoryRequiresExactLastWriterAndCurrentMapping(t *testing.T) {
	batch, mapper, member := retainedMemberInventoryCase(t)
	provider := directoryRoleProviderAuthority{present: true, enabled: true, version: 3, mapping: 5}
	if matched, err := matchesDirectoryRetainedMember(batch, mapper, member, provider, 7); err != nil || !matched {
		t.Fatal("exact admitted last writer did not match", err)
	}
	for name, edit := range map[string]func(*organizationpg.DirectoryTeamMemberInventoryEntry){
		"legacy": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Source = organizationpg.DirectoryTeamMemberSource{}
		},
		"scope": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Source.Scope.UserID = "other" },
		"resource": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Source.MemberResourceID = "AwMDAwMDAwMDAwMDAwMDAw"
		},
		"local link": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Parent.Scope.UserID = "other"
			e.Source.Scope.UserID = "other"
		},
		"provider epoch":   func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Source.ProviderVersion++ },
		"mapping epoch":    func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Source.MappingVersion++ },
		"connection epoch": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Source.ConnectionVersion++ },
		"role-backed":      func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Parent.RetainedGrantVersion = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := member
			edit(&changed)
			if matched, err := matchesDirectoryRetainedMember(batch, mapper, changed, provider, 7); err != nil || matched {
				t.Fatal("unproven or changed last writer selected a target", err)
			}
		})
	}
}

func TestDirectoryRetainedMemberInventoryExplicitAbsenceNeverSelectsRemoval(t *testing.T) {
	_, _, retained := retainedMemberInventoryCase(t)
	local := directoryDriftProjection{observed: true, membership: organizationpg.DirectoryTeamMembershipObservation{Source: true, Local: true, Version: 11, MemberVersion: 13}}
	otherMember := local
	otherMember.membership.MemberVersion++
	otherParent := local
	otherParent.membership.Version++
	active := scimpostgres.DirectoryUserObservation{State: scimpostgres.DirectoryMembershipUserActive, Revision: `"revision"`}
	for _, tc := range []struct {
		name       string
		state      directoryRetainedMemberSourceObservation
		mapped     bool
		local      directoryDriftProjection
		kind       scimorganization.DirectoryMembershipDriftKind
		source     scimpostgres.DirectoryGroupEdgeState
		localGrant bool
	}{
		{"same-state", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgePresent, user: active}, true, local, scimorganization.DirectoryMembershipDriftInSync, scimpostgres.DirectoryGroupEdgePresent, true},
		{"explicit withdrawn edge", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeAbsent, user: active}, true, local, scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant, scimpostgres.DirectoryGroupEdgeAbsent, true},
		{"legacy", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeAbsent, user: active}, false, local, scimorganization.DirectoryMembershipDriftConflict, scimpostgres.DirectoryGroupEdgeUnproven, false},
		{"unproven User", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgePresent}, true, local, scimorganization.DirectoryMembershipDriftConflict, scimpostgres.DirectoryGroupEdgeUnproven, false},
		{"inactive User", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeInactiveUser, user: scimpostgres.DirectoryUserObservation{State: scimpostgres.DirectoryMembershipUserInactive}}, true, local, scimorganization.DirectoryMembershipDriftConflict, scimpostgres.DirectoryGroupEdgeInactiveUser, false},
		{"local unobservable", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeAbsent, user: active}, true, directoryDriftProjection{}, scimorganization.DirectoryMembershipDriftConflict, scimpostgres.DirectoryGroupEdgeAbsent, false},
		{"different current member", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeAbsent, user: active}, true, otherMember, scimorganization.DirectoryMembershipDriftConflict, scimpostgres.DirectoryGroupEdgeAbsent, false},
		{"different parent version", directoryRetainedMemberSourceObservation{edge: scimpostgres.DirectoryGroupEdgeAbsent, user: active}, true, otherParent, scimorganization.DirectoryMembershipDriftConflict, scimpostgres.DirectoryGroupEdgeAbsent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := classifyDirectoryRetainedMemberInventoryDrift(retained, tc.state, tc.mapped, tc.local)
			if err != nil || got.Retained != retained || got.Source != tc.source || got.Drift.Kind != tc.kind || got.Drift.LocalGrant != tc.localGrant {
				t.Fatal("retained membership classification lost exact proof boundary", err)
			}
		})
	}
}

func TestDirectoryRetainedMemberInventoryPrivateOutput(t *testing.T) {
	_, _, retained := retainedMemberInventoryCase(t)
	retained.Parent.Scope.UserID = "private-member"
	for _, value := range []any{DirectoryRetainedMemberInventoryDriftRequest{}, DirectoryRetainedMemberInventoryDriftEntry{Retained: retained}, DirectoryRetainedMemberInventoryDrift{}} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private-") {
				t.Fatal("retained member identity disclosed")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("retained member preview serialized", err)
		}
	}
}
