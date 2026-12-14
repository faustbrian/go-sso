package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryMixedDiscoveredGroupWithdrawalRequiresRetainedOwner(t *testing.T) {
	for _, worker := range []*DirectoryMixedSyncService{nil, {}} {
		for _, limit := range []uint16{0, 1, 128, 129} {
			result, err := worker.ApplyDiscoveredGroupWithdrawal(context.Background(), "provider", limit)
			if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
				t.Fatal("an absent retained owner admitted Group discovery", err)
			}
		}
	}
}

func TestDirectoryMixedDiscoveredGroupWithdrawalMapsOnlyExactCurrentOrdinaryParent(t *testing.T) {
	batch, groups, member := retainedMemberInventoryCase(t)
	batch.Generation = 1
	batch.PredecessorCheckpoint = [32]byte{1}
	users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: batch.ProviderID, ConnectionID: batch.ConnectionID, MappingVersion: batch.MappingVersion,
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: string(member.Source.MemberResourceID), UserID: member.Parent.Scope.UserID}}, AllowWithdrawal: true})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{Users: users, Groups: groups})
	if err != nil {
		t.Fatal(err)
	}
	worker := &DirectoryMixedSyncService{mapping: mapping}
	mapped, selected, err := worker.mapDiscoveredGroupWithdrawal(batch, member, 3, 7)
	if err != nil || !selected || len(mapped.Children) != 1 || !isDiscoveredWithdrawalIntent(mapped.Children[0]) {
		t.Fatal("exact attributed parent did not select its ordinary removal", err)
	}
	for name, edit := range map[string]func(*organizationpg.DirectoryTeamMemberInventoryEntry){
		"legacy": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Source = organizationpg.DirectoryTeamMemberSource{}
		},
		"inactive-parent": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Parent.Active = false },
		"role-backed":     func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Parent.RetainedGrantVersion = 2 },
		"source-epoch":    func(e *organizationpg.DirectoryTeamMemberInventoryEntry) { e.Source.ConnectionVersion++ },
		"wrong-member": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Source.MemberResourceID = "AwMDAwMDAwMDAwMDAwMDAw"
		},
		"wrong-local-link": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Parent.Scope.UserID = "other"
			e.Source.Scope.UserID = "other"
		},
		"wrong-team": func(e *organizationpg.DirectoryTeamMemberInventoryEntry) {
			e.Parent.Scope.TeamID = "other"
			e.Source.Scope.TeamID = "other"
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := member
			edit(&changed)
			if _, selected, err := worker.mapDiscoveredGroupWithdrawal(batch, changed, 3, 7); err != nil || selected {
				t.Fatal("nonmatching or ambiguous provenance selected a removal", err)
			}
		})
	}
}
