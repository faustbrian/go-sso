package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryRetainedRoleInventoryDriftRejectsMissingService(t *testing.T) {
	var service *DirectoryGroupRoleSyncService
	got, err := service.ObserveRetainedInventoryDrift(context.Background(), DirectoryRetainedRoleInventoryDriftRequest{})
	if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(got, DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("missing service disclosed retained roles", err)
	}
}

func TestDirectoryRetainedRoleInventoryDriftKeepsInactiveHistoricalRoleParents(t *testing.T) {
	first := organizationpg.DirectoryTeamInventoryEntry{Active: true, Version: 2, RetainedGrantVersion: 2}
	inactive := organizationpg.DirectoryTeamInventoryEntry{Active: false, Version: 8, RetainedGrantVersion: 6}
	membershipOnly := organizationpg.DirectoryTeamInventoryEntry{Active: true, Version: 5}
	got := directoryRetainedRoleEntries([]organizationpg.DirectoryTeamInventoryEntry{first, membershipOnly, inactive})
	if !reflect.DeepEqual(got, []organizationpg.DirectoryTeamInventoryEntry{first, inactive}) {
		t.Fatal("inactive historical role was erased or membership-only parent became a role candidate")
	}
}

func TestDirectoryRetainedRoleInventoryDriftClassifiesOnlyProvenMappedRoles(t *testing.T) {
	expected := organizationpg.DirectoryTeamRoleSource{MemberResourceID: "historical-user-resource", RoleID: "role", ProviderVersion: 4, MappingVersion: 3, ConnectionVersion: 2}
	retained := organizationpg.DirectoryTeamInventoryEntry{Retained: expected, RetainedGrantVersion: 7, RetainedBindingVersion: 9, Version: 7, Active: true}
	local := directoryRoleDriftAttribution{observed: true, value: organizationpg.DirectoryTeamRoleAttribution{
		Retained: expected, RetainedGrantVersion: 7, RetainedBindingVersion: 9, CurrentRoleVersion: 1, CurrentBindingVersion: 9,
	}}
	local.value.Membership.Source, local.value.Membership.Local, local.value.Membership.Version = true, true, 7
	for _, tc := range []struct {
		name   string
		source scimpostgres.DirectoryGroupEdgeState
		mapped bool
		local  directoryRoleDriftAttribution
		want   DirectoryGroupRoleDrift
	}{
		{"present", scimpostgres.DirectoryGroupEdgePresent, true, local, DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftInSync, Source: scimpostgres.DirectoryGroupEdgePresent, LocalMembership: true}},
		{"withdrawn", scimpostgres.DirectoryGroupEdgeAbsent, true, local, DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftUnexpected, Source: scimpostgres.DirectoryGroupEdgeAbsent, LocalMembership: true}},
		{"unproven", scimpostgres.DirectoryGroupEdgeUnproven, true, local, DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftConflict, Source: scimpostgres.DirectoryGroupEdgeUnproven}},
		{"inactive", scimpostgres.DirectoryGroupEdgeInactiveUser, true, local, DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftConflict, Source: scimpostgres.DirectoryGroupEdgeInactiveUser}},
		{"mapping-mismatch", scimpostgres.DirectoryGroupEdgeAbsent, false, local, DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftConflict, Source: scimpostgres.DirectoryGroupEdgeUnproven}},
		{"local-unobservable", scimpostgres.DirectoryGroupEdgeAbsent, true, directoryRoleDriftAttribution{}, DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftConflict, Source: scimpostgres.DirectoryGroupEdgeAbsent}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyDirectoryRetainedRoleInventoryDrift(retained, directoryRetainedRoleSourceObservation{edge: tc.source}, tc.mapped, tc.local, expected)
			if got.Retained != retained || got.Drift != tc.want {
				t.Fatal("retained identity or proven classification changed", got.Drift)
			}
		})
	}
	staleExpected := expected
	staleExpected.ProviderVersion++
	got := classifyDirectoryRetainedRoleInventoryDrift(retained, directoryRetainedRoleSourceObservation{edge: scimpostgres.DirectoryGroupEdgePresent}, true, local, staleExpected)
	if got.Drift.Kind != DirectoryGroupRoleDriftStale || !got.Drift.LocalMembership {
		t.Fatal("current provider provenance did not expose a stale retained claim")
	}
	tombstone := directoryRetainedRoleSourceObservation{edge: scimpostgres.DirectoryGroupEdgeInactiveUser, user: scimpostgres.DirectoryUserObservation{State: scimpostgres.DirectoryMembershipUserDeleted, Revision: `"delete-command"`}}
	got = classifyDirectoryRetainedRoleInventoryDrift(retained, tombstone, true, local, expected)
	if got.User != tombstone.user || got.Drift != (DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftUnexpected, Source: scimpostgres.DirectoryGroupEdgeInactiveUser, LocalMembership: true}) {
		t.Fatal("exact canonical User tombstone was confused with ordinary inactive User state")
	}
}

func TestDirectoryRetainedRoleInventoryDriftFormattingRedacts(t *testing.T) {
	for _, value := range []any{DirectoryRetainedRoleInventoryDriftRequest{}, DirectoryRetainedRoleInventoryDriftEntry{}, DirectoryRetainedRoleInventoryDrift{}} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(verb, value)
			if got != "sso.postgres.DirectoryRetainedRoleInventoryDriftRequest(redacted)" && got != "sso.postgres.DirectoryRetainedRoleInventoryDriftEntry(redacted)" && got != "sso.postgres.DirectoryRetainedRoleInventoryDrift(redacted)" {
				t.Fatal("retained role report formatting was not redacted")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("retained role report serialized", err)
		}
	}
}
