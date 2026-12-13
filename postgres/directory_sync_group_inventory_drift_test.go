package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryGroupInventoryDriftRejectsMissingService(t *testing.T) {
	var service *DirectoryGroupSyncService
	report, err := service.ObserveInventoryDrift(t.Context(), DirectoryGroupInventoryDriftRequest{})
	if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(report, DirectoryGroupInventoryDrift{}) {
		t.Fatal("an absent configured Group service disclosed an inventory report", err)
	}
}

func TestDirectoryGroupInventoryDriftPlansOnlyExactDirectUserTargets(t *testing.T) {
	batch := sso.DirectoryDeltaBatch{TenantID: "tenant-a", OrganizationID: "organization-a", ProviderID: "provider-a", ConnectionID: "connection-a", MappingVersion: 7}
	mapper, err := scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: batch.ProviderID, ConnectionID: batch.ConnectionID, MappingVersion: batch.MappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: "group-live", TeamID: "team-exact"}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: "member-exact", UserID: "canonical-local"}, {MemberID: "member-changed", UserID: "old-local"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	source := directoryGroupInventorySource{
		groups: scimpostgres.DirectoryGroupInventory{Complete: true, Groups: []scimpostgres.DirectoryGroupInventoryEntry{
			{ResourceID: "group-live", Revision: `"group-revision"`, Generation: 9, CommandID: "group-command", Members: []scimpostgres.DirectoryGroupMemberReference{
				{ResourceID: "member-exact", Type: "User"}, {ResourceID: "nested-group", Type: "Group"},
				{ResourceID: "member-changed", Type: "User"}, {ResourceID: "member-unproven", Type: "User"}, {ResourceID: "member-missing", Type: "User"},
			}},
			{ResourceID: "group-deleted", Deleted: true},
		}},
		users: scimpostgres.DirectoryUserInventory{Complete: true, Users: []scimpostgres.DirectoryUserInventoryEntry{
			{ResourceID: "member-exact", UserID: "canonical-local", State: scimpostgres.DirectoryMembershipUserActive, Revision: `"user-revision"`, Generation: 3, CommandID: "user-command"},
			{ResourceID: "member-changed", UserID: "new-local", State: scimpostgres.DirectoryMembershipUserActive},
			{ResourceID: "member-unproven", UserID: "unproven-local"},
		}},
	}
	plan, complete, err := planDirectoryGroupInventoryDrift(batch, mapper, source, 4)
	if err != nil || !complete || len(plan.entries) != 4 || len(plan.edges) != 1 || len(plan.targets) != 1 || !reflect.DeepEqual(plan.indices, []int{0}) {
		t.Fatal("direct candidate planning lost exact scope, ignored refs, or bounded mapping disposition", err)
	}
	first := plan.entries[0]
	if first.GroupID != "group-live" || first.GroupRevision != `"group-revision"` || first.GroupGeneration != 9 || first.GroupCommandID != "group-command" ||
		first.MemberResourceID != "member-exact" || first.User != source.users.Users[0] || first.TeamID != "team-exact" || first.Disposition != DirectoryGroupInventoryMapped ||
		plan.edges[0].UserID != "canonical-local" || plan.targets[0].UserID != "canonical-local" || plan.targets[0].TeamID != "team-exact" {
		t.Fatal("a source resource ID replaced its actual local User link or native metadata")
	}
	for i, disposition := range []DirectoryGroupInventoryDisposition{DirectoryGroupInventoryMappingMismatch, DirectoryGroupInventoryUnprovenUser, DirectoryGroupInventoryUnprovenUser} {
		entry := plan.entries[i+1]
		if entry.Disposition != disposition || entry.TeamID != "" || entry.Drift != (scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}) {
			t.Fatal("unmapped, changed or unproven source selected an organization attribution target")
		}
	}
	if plan.entries[3].User.UserID != "" {
		t.Fatal("a missing User resource fabricated a local identity")
	}
	if over, complete, err := planDirectoryGroupInventoryDrift(batch, mapper, source, 3); err != nil || complete || !reflect.DeepEqual(over, directoryGroupInventoryPlan{}) {
		t.Fatal("the direct User candidate bound disclosed a usable prefix", err)
	}
	batch.MappingVersion++
	changed, complete, err := planDirectoryGroupInventoryDrift(batch, mapper, source, 4)
	if err != nil || !complete || len(changed.edges) != 0 || changed.entries[0].Disposition != DirectoryGroupInventoryMappingMismatch {
		t.Fatal("a different immutable mapping version selected a team or local User", err)
	}
}

func TestDirectoryGroupInventoryDriftProtectsImplicitSerialization(t *testing.T) {
	for _, value := range []any{
		DirectoryGroupInventoryDriftRequest{},
		DirectoryGroupInventoryDriftEntry{GroupID: "private-group", MemberResourceID: "private-member"},
		DirectoryGroupInventoryDrift{Complete: true},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(verb, value)
			if text != "sso.postgres.DirectoryGroupInventoryDriftRequest(redacted)" && text != "sso.postgres.DirectoryGroupInventoryDriftEntry(redacted)" && text != "sso.postgres.DirectoryGroupInventoryDrift(redacted)" {
				t.Fatal("implicit formatting disclosed a private source identity")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("private inventory drift was implicitly serializable", err)
		}
	}
}
