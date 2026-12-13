package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryUserInventoryDriftRejectsMissingService(t *testing.T) {
	var service *DirectoryUserSyncService
	result, err := service.ObserveInventoryDrift(context.Background(), DirectoryUserInventoryDriftRequest{})
	if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, DirectoryUserInventoryDrift{}) {
		t.Fatal("an absent configured service disclosed inventory drift", err)
	}
}

func TestDirectoryUserInventoryDriftPreservesOwnerIdentityAndClassifications(t *testing.T) {
	entries := []scimpostgres.DirectoryUserInventoryEntry{
		{ResourceID: "active-resource", UserID: "canonical-local", State: scimpostgres.DirectoryMembershipUserActive, Revision: `"active-revision"`, Generation: 7, CommandID: "active-command"},
		{ResourceID: "inactive-resource", UserID: "inactive-local", State: scimpostgres.DirectoryMembershipUserInactive, Revision: `"inactive-revision"`, Generation: 9, CommandID: "inactive-command"},
		{ResourceID: "deleted-resource", UserID: "deleted-local", State: scimpostgres.DirectoryMembershipUserDeleted, Revision: `"delete-command"`, Generation: 10, CommandID: "delete-command"},
		{ResourceID: "unproven-resource", UserID: "unproven-local", Generation: 2, CommandID: "unproven-command"},
	}
	member := organization.Member{Active: true}
	local := []organizationpg.DirectoryMembershipAttribution{
		{Membership: organizationpg.DirectoryMembershipObservation{Member: member}, Local: true},
		{Membership: organizationpg.DirectoryMembershipObservation{Member: member, ContributionActive: true}, OtherSource: true},
		{Membership: organizationpg.DirectoryMembershipObservation{Member: member}, Local: true},
		{Membership: organizationpg.DirectoryMembershipObservation{Member: member, ContributionActive: true}, Local: true, OtherSource: true},
	}
	want := []DirectoryUserInventoryDriftEntry{
		{Source: entries[0], Drift: DirectoryUserDrift{Kind: scimorganization.DirectoryMembershipDriftMissingSourceGrant,
			Source: scimpostgres.DirectoryUserObservation{State: entries[0].State, Revision: entries[0].Revision}, LocalGrant: true}},
		{Source: entries[1], Drift: DirectoryUserDrift{Kind: scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant,
			Source: scimpostgres.DirectoryUserObservation{State: entries[1].State, Revision: entries[1].Revision}, OtherSource: true}},
		{Source: entries[2], Drift: DirectoryUserDrift{Kind: scimorganization.DirectoryMembershipDriftInSync,
			Source: scimpostgres.DirectoryUserObservation{State: entries[2].State, Revision: entries[2].Revision}, LocalGrant: true}},
		{Source: entries[3], Drift: DirectoryUserDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}},
	}
	got := classifyDirectoryUserInventoryDrift(entries, local)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("inventory drift changed persisted identity, generation, revision, classification or independent origin flags", got)
	}
}

func TestDirectoryUserInventoryDriftFormattingRedactsIdentities(t *testing.T) {
	for _, value := range []any{
		DirectoryUserInventoryDriftRequest{GenerationID: identity.CommandID("sensitive-generation")},
		DirectoryUserInventoryDrift{Complete: true, Users: []DirectoryUserInventoryDriftEntry{{Source: scimpostgres.DirectoryUserInventoryEntry{ResourceID: "sensitive-resource"}}}},
		DirectoryUserInventoryDriftEntry{Source: scimpostgres.DirectoryUserInventoryEntry{UserID: "sensitive-local"}},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(verb, value)
			if got != "sso.postgres.DirectoryUserInventoryDriftRequest(redacted)" && got != "sso.postgres.DirectoryUserInventoryDrift(redacted)" && got != "sso.postgres.DirectoryUserInventoryDriftEntry(redacted)" {
				t.Fatal("inventory drift formatting disclosed retained identity", verb)
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("inventory drift identities were JSON serializable", err)
		}
	}
}
