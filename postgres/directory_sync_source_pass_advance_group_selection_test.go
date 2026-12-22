package postgres

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectorySourcePassGroupSelectionMapsTypedOriginalOrderAndStableIDs(t *testing.T) {
	worker, key, page, users := directorySourcePassGroupSelectionCase(t)
	mapped, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 2)
	if err != nil || len(mapped.Children) != 2 || len(mapped.Source.Deltas) != 2 {
		t.Fatal("complete mapped native page did not select both typed original children", err)
	}
	role, roleOK := mapped.Children[0].Role()
	member, memberOK := mapped.Children[1].Membership()
	if !roleOK || !memberOK || role.Membership.GroupID != "role-group" || role.RoleID != "reader" || role.Membership.UserID != "local-a" || member.GroupID != "ordinary-group" || member.UserID != "local-b" || member.Action != sso.DirectoryMembershipAdd {
		t.Fatal("native Group order, explicit role policy or persisted User links changed")
	}
	if role.Membership.CommandID == member.CommandID || role.Membership.CommandID == page.Groups[0].CommandID || member.CommandID == page.Groups[1].CommandID {
		t.Fatal("selected children reused imported native Group commands or collided")
	}
	retry, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 128)
	if err != nil || !reflect.DeepEqual(retry, mapped) {
		t.Fatal("larger retry budget replaced original ordered child identities", err)
	}
	key.generation.Version++
	later, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 2)
	if err != nil || reflect.DeepEqual(later.Source.Deltas, mapped.Source.Deltas) {
		t.Fatal("a later original expected version reused an earlier page attempt's children", err)
	}
}

func TestDirectorySourcePassGroupSelectionRejectsIncompleteUnmappedAndNestedPage(t *testing.T) {
	for _, name := range []string{"incomplete-users", "missing-user", "unknown-user-state", "different-local-user", "unmapped-group", "nested-group", "edge-budget", "wrong-mapping-version"} {
		t.Run(name, func(t *testing.T) {
			worker, key, page, users := directorySourcePassGroupSelectionCase(t)
			maximum := 2
			switch name {
			case "incomplete-users":
				users.Complete = false
			case "missing-user":
				users.Users = users.Users[:1]
			case "unknown-user-state":
				users.Users[0].State = 0
			case "different-local-user":
				users.Users[0].UserID = "different-local"
			case "unmapped-group":
				page.Groups[1].ResourceID = "unknown-group"
			case "nested-group":
				page.Groups[0].Members[0].Type = "Group"
			case "edge-budget":
				maximum = 1
			case "wrong-mapping-version":
				key.generation.MappingVersion++
			}
			mapped, err := worker.mapDirectorySourcePassGroupPage(key, page, users, maximum)
			if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(mapped, scimorganization.DirectoryMixedBatch{}) {
				t.Fatal("unproven selection returned a usable prefix or no-effect success", err)
			}
		})
	}
}

// Once a deleted User's tombstone expires, the Group's reference no longer
// resolves to a User: that member is unknown, not deleted, and still refuses.
func TestDirectorySourcePassGroupSelectionRefusesExpiredAndUnlinkedMembers(t *testing.T) {
	for _, name := range []string{"expired-tombstone", "unlinked-user", "inactive-unlinked", "deleted-unlinked"} {
		t.Run(name, func(t *testing.T) {
			worker, key, page, users := directorySourcePassGroupSelectionCase(t)
			switch name {
			case "expired-tombstone":
				users.Users = users.Users[:1]
			case "unlinked-user":
				users.Users[1].UserID = ""
			case "inactive-unlinked":
				users.Users[1].UserID = ""
				users.Users[1].State = scimpostgres.DirectoryMembershipUserInactive
			case "deleted-unlinked":
				users.Users[1].UserID = ""
				users.Users[1].State = scimpostgres.DirectoryMembershipUserDeleted
			}
			mapped, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 4)
			if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(mapped, scimorganization.DirectoryMixedBatch{}) {
				t.Fatal("an expired or unlinked member did not refuse the page", err)
			}
		})
	}
}

// A source keeps deactivated Users in their Groups, and go-scim's User DELETE
// leaves deleted Users' references there too. The same such User in two Groups,
// listed before and after active members, contributes nothing and leaves every
// other child exactly as if it were absent.
func TestDirectorySourcePassGroupSelectionSkipsInactiveAndDeletedMembers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state scimpostgres.DirectoryUserMembershipState
	}{{"inactive", scimpostgres.DirectoryMembershipUserInactive}, {"deleted", scimpostgres.DirectoryMembershipUserDeleted}} {
		state := tc.state
		t.Run(tc.name, func(t *testing.T) {
			worker, key, page, users := directorySourcePassGroupSelectionCase(t)
			baseline, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 4)
			if err != nil {
				t.Fatal(err)
			}
			// The ordinary Group's only member is skipped, so only the role
			// Group's child remains, unchanged.
			ordinary := users
			ordinary.Users = append([]scimpostgres.DirectoryUserInventoryEntry(nil), users.Users...)
			ordinary.Users[1].State = state
			roleOnly, err := worker.mapDirectorySourcePassGroupPage(key, page, ordinary, 4)
			if err != nil || len(roleOnly.Children) != 1 || len(roleOnly.Source.Deltas) != 1 ||
				!reflect.DeepEqual(roleOnly.Children[0], baseline.Children[0]) || !reflect.DeepEqual(roleOnly.Source.Deltas[0], baseline.Source.Deltas[0]) {
				t.Fatal("a skipped ordinary member did not leave only the role Group's child", err)
			}
			if _, ok := roleOnly.Children[0].Role(); !ok {
				t.Fatal("the remaining child is not the role Group's")
			}
			users.Users = append(users.Users, scimpostgres.DirectoryUserInventoryEntry{ResourceID: "native-c", UserID: identity.UserID("local-c"), State: state})
			skipped := scimpostgres.DirectoryGroupMemberReference{Type: "User", ResourceID: "native-c"}
			page.Groups[0].Members = []scimpostgres.DirectoryGroupMemberReference{page.Groups[0].Members[0], skipped}
			page.Groups[1].Members = []scimpostgres.DirectoryGroupMemberReference{skipped, page.Groups[1].Members[0]}
			mapped, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 4)
			if err != nil || !reflect.DeepEqual(mapped, baseline) {
				t.Fatal("a skipped member changed the selected children or refused the page", err)
			}
			for i := range users.Users[:2] {
				users.Users[i].State = state
			}
			none, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 4)
			if err != nil || none.Source.Deltas != nil || none.Children != nil {
				t.Fatal("a page of only skipped members did not select nothing", err)
			}
		})
	}
}

func TestDirectorySourcePassGroupSelectionRequiresExactLocalAttribution(t *testing.T) {
	worker, key, page, users := directorySourcePassGroupSelectionCase(t)
	mapped, err := worker.mapDirectorySourcePassGroupPage(key, page, users, 2)
	if err != nil {
		t.Fatal(err)
	}
	reports := []DirectoryMixedDrift{
		{Kind: DirectoryMixedDriftRole, Role: DirectoryGroupRoleDrift{Kind: DirectoryGroupRoleDriftMissing}},
		{Kind: DirectoryMixedDriftGroup, Group: scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftMissingSourceGrant, LocalGrant: true}},
	}
	selected, err := directorySourcePassGroupEffectDeltas(mapped, reports)
	if err != nil || !reflect.DeepEqual(selected, mapped.Source.Deltas) {
		t.Fatal("an independent local membership replaced exact source attribution", err)
	}
	reports[0].Role.Kind = DirectoryGroupRoleDriftInSync
	reports[1].Group.Kind = scimorganization.DirectoryMembershipDriftInSync
	selected, err = directorySourcePassGroupEffectDeltas(mapped, reports)
	if err != nil || len(selected) != 0 {
		t.Fatal("exact already-settled attribution selected replacement children", err)
	}
	reports[0].Role.Kind = DirectoryGroupRoleDriftStale
	if selected, err = directorySourcePassGroupEffectDeltas(mapped, reports); !errors.Is(err, sso.ErrDirectoryReconciliation) || selected != nil {
		t.Fatal("stale role attribution became an unrequested repair or no-op", err)
	}
	reports[0].Role.Kind = DirectoryGroupRoleDriftInSync
	reports[1].Group.Kind = scimorganization.DirectoryMembershipDriftConflict
	if selected, err = directorySourcePassGroupEffectDeltas(mapped, reports); !errors.Is(err, sso.ErrDirectoryReconciliation) || selected != nil {
		t.Fatal("unobserved or ineligible attribution became no-op progress", err)
	}
}

func directorySourcePassGroupSelectionCase(t *testing.T) (*DirectoryMixedSyncService, directorySourcePassGeneration, scimpostgres.DirectoryGroupInventoryPage, scimpostgres.DirectoryUserInventory) {
	t.Helper()
	scope := scim.Scope{TenantID: "tenant-a", OrganizationID: "organization-a", ProviderID: "provider-a", ConnectionID: "connection-a"}
	key := directorySourcePassGeneration{scope: scope, generation: DirectorySyncGeneration{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Provider: "provider-a", Number: 1, Version: 4, MappingVersion: 7, ProviderVersion: 3, Checkpoint: [32]byte{1}}}
	config := scimorganization.DirectoryMappingConfig{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: "provider-a", ConnectionID: scope.ConnectionID, MappingVersion: 7,
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: "native-a", UserID: "local-a"}, {MemberID: "native-b", UserID: "local-b"}}}
	config.Groups = []scimorganization.DirectoryGroupTeamMapping{{GroupID: "ordinary-group", TeamID: "team-a"}}
	groups, err := scimorganization.NewDirectoryMapper(config)
	if err != nil {
		t.Fatal(err)
	}
	config.Groups = []scimorganization.DirectoryGroupTeamMapping{{GroupID: "role-group", TeamID: "team-a"}}
	roles, err := scimorganization.NewDirectoryRoleMapper(scimorganization.DirectoryRoleMappingConfig{Directory: config, Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: "role-group", TeamID: "team-a", RoleID: "reader"}}})
	if err != nil {
		t.Fatal(err)
	}
	userMapping, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: "provider-a", ConnectionID: scope.ConnectionID, MappingVersion: 7, Members: config.Members, AllowAdmission: true})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{Users: userMapping, Groups: groups, Roles: roles})
	if err != nil {
		t.Fatal(err)
	}
	page := scimpostgres.DirectoryGroupInventoryPage{Complete: true, Groups: []scimpostgres.DirectoryGroupInventoryEntry{
		{ResourceID: "role-group", CommandID: "AgICAgICAgICAgICAgICAg", Revision: `"role"`, Generation: 1, Members: []scimpostgres.DirectoryGroupMemberReference{{Type: "User", ResourceID: "native-a"}}},
		{ResourceID: "ordinary-group", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", Revision: `"ordinary"`, Generation: 1, Members: []scimpostgres.DirectoryGroupMemberReference{{Type: "User", ResourceID: "native-b"}}},
	}}
	users := scimpostgres.DirectoryUserInventory{Complete: true, Users: []scimpostgres.DirectoryUserInventoryEntry{
		{ResourceID: "native-a", UserID: identity.UserID("local-a"), State: scimpostgres.DirectoryMembershipUserActive},
		{ResourceID: "native-b", UserID: identity.UserID("local-b"), State: scimpostgres.DirectoryMembershipUserActive},
	}}
	return &DirectoryMixedSyncService{mapping: mapping}, key, page, users
}
