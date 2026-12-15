package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

type discoveredRoleWithdrawalAPI interface {
	ApplyDiscoveredRoleWithdrawal(context.Context, sso.ProviderID, uint16) (sso.DirectoryApplyResult, error)
}

func TestDirectoryMixedDiscoveredRoleWithdrawalSealedOriginalRejectsProfileDropOrMismatch(t *testing.T) {
	batch, worker, parent := discoveredRoleWithdrawalCase(t)
	delta, err := sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", string(parent.Scope.GroupID), string(parent.Retained.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	batch.Deltas = []sso.DirectoryDelta{delta}
	mapped, err := worker.mapping.MapDirectoryMixedDelta(batch)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := batch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	plain := directoryMixedCommitment(commitment, mapped.Children)
	base := &directorySyncChild{batch: batch, generation: DirectorySyncGeneration{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Number: batch.Generation, ProviderVersion: 3},
		commitment: directoryDiscoveredRoleWithdrawalCommitment(plain)}
	base.admission.bindings.ActorID, base.admission.scope.PolicyNamespace = "directory-actor", "directory-authority"
	request := DirectoryMixedApplyRequest{GenerationID: base.generation.ID, ProviderID: batch.ProviderID, MappingVersion: batch.MappingVersion,
		PredecessorCheckpoint: batch.PredecessorCheckpoint, Deltas: batch.Deltas}
	payload, _, _, _ := providerLoginPayloadFixture(t)
	custody := directoryMixedCustody{payload: payload}
	wire, err := custody.seal(t.Context(), base, request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := payload.open(t.Context(), aad, wire, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
	if err != nil {
		t.Fatal("open the exact tagged original", err)
	}
	defer clear(opened)
	legacyBytes, err := encodeDirectoryMixedOriginal(request)
	if err != nil || !bytes.Equal(legacyBytes, opened) {
		t.Fatal("tagging changed the existing canonical original bytes", err)
	}
	defer clear(legacyBytes)
	for _, replacement := range [][32]byte{plain, {}, {1}} {
		base.commitment = replacement
		aad, err := directoryMixedOriginalContext(base)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := payload.open(t.Context(), aad, wire, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
		clear(opened)
		if err == nil {
			t.Fatal("dropping or changing the profile commitment authenticated the sealed original")
		}
	}
}

func TestDirectoryMixedDiscoveredRoleWithdrawalHasBoundedPublicEntry(t *testing.T) {
	consumer, ok := any((*DirectoryMixedSyncService)(nil)).(discoveredRoleWithdrawalAPI)
	if !ok {
		t.Fatal("retained mixed service cannot discover a role withdrawal without caller-supplied resource or command IDs")
	}
	for _, limit := range []uint16{0, 1, 128, 129} {
		result, err := consumer.ApplyDiscoveredRoleWithdrawal(context.Background(), "provider", limit)
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
			t.Fatal("missing custody owner admitted role discovery", err)
		}
	}
}

func discoveredRoleWithdrawalCase(t *testing.T) (sso.DirectoryDeltaBatch, *DirectoryMixedSyncService, organizationpg.DirectoryTeamInventoryEntry) {
	t.Helper()
	batch, _, member := retainedMemberInventoryCase(t)
	batch.Generation, batch.PredecessorCheckpoint = 1, [32]byte{1}
	roles, err := scimorganization.NewDirectoryRoleMapper(scimorganization.DirectoryRoleMappingConfig{
		Directory: scimorganization.DirectoryMappingConfig{
			TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: batch.ProviderID, ConnectionID: batch.ConnectionID, MappingVersion: batch.MappingVersion,
			Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: string(member.Parent.Scope.GroupID), TeamID: member.Parent.Scope.TeamID}},
			Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: string(member.Source.MemberResourceID), UserID: member.Parent.Scope.UserID}},
		}, Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: string(member.Parent.Scope.GroupID), TeamID: member.Parent.Scope.TeamID, RoleID: "reader"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: batch.ProviderID, ConnectionID: batch.ConnectionID, MappingVersion: batch.MappingVersion,
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: string(member.Source.MemberResourceID), UserID: member.Parent.Scope.UserID}}, AllowWithdrawal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mixed, err := scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{Users: users, Roles: roles})
	if err != nil {
		t.Fatal(err)
	}
	parent := member.Parent
	parent.RetainedGrantVersion, parent.RetainedBindingVersion = parent.Version, 9
	parent.Retained = organizationpg.DirectoryTeamRoleSource{Scope: parent.Scope, MemberResourceID: member.Source.MemberResourceID, RoleID: "reader",
		ProviderVersion: member.Source.ProviderVersion, MappingVersion: member.Source.MappingVersion, ConnectionVersion: member.Source.ConnectionVersion}
	return batch, &DirectoryMixedSyncService{mapping: mixed, core: &DirectoryGroupSyncService{}}, parent
}

func TestDirectoryMixedDiscoveredRoleWithdrawalRestoresOnlyAuthenticatedExactCommitment(t *testing.T) {
	batch, worker, parent := discoveredRoleWithdrawalCase(t)
	delta, err := sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", string(parent.Scope.GroupID), string(parent.Retained.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	batch.Deltas = []sso.DirectoryDelta{delta}
	mapped, err := worker.mapping.MapDirectoryMixedDelta(batch)
	if err != nil {
		t.Fatal(err)
	}
	original, err := batch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	plain := directoryMixedCommitment(original, mapped.Children)
	tagged := directoryDiscoveredRoleWithdrawalCommitment(plain)
	if tagged == plain || tagged == ([32]byte{}) {
		t.Fatal("active-role selection did not have a distinct stable commitment")
	}
	worker.activeRoleWithdrawal = true
	legacy, err := worker.restoreDiscoveredRoleWithdrawalProfile(batch, plain)
	if err != nil || legacy.activeRoleWithdrawal || legacy.core != worker.core {
		t.Fatal("entrypoint's transient flag relabeled a legacy original", err)
	}
	worker.activeRoleWithdrawal = false
	restored, err := worker.restoreDiscoveredRoleWithdrawalProfile(batch, tagged)
	if err != nil || !restored.activeRoleWithdrawal || !restored.discoveredWithdrawal || restored.core == worker.core {
		t.Fatal("authenticated original lost active-only child selection", err)
	}
	if _, wrapped := restored.core.config.ApplyAuthorization.(directoryDiscoveredRoleWithdrawalAuthorization); !wrapped {
		t.Fatal("public Resume omitted original inventory permission from active-only work")
	}
	for _, retained := range [][32]byte{{}, original, {1}} {
		if _, err := worker.restoreDiscoveredRoleWithdrawalProfile(batch, retained); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("unknown profile commitment was accepted", err)
		}
	}
	delta, err = sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", string(parent.Scope.GroupID), string(parent.Retained.MemberResourceID), sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	batch.Deltas = []sso.DirectoryDelta{delta}
	mapped, err = worker.mapping.MapDirectoryMixedDelta(batch)
	if err != nil {
		t.Fatal(err)
	}
	original, err = batch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	wrongDirection := directoryDiscoveredRoleWithdrawalCommitment(directoryMixedCommitment(original, mapped.Children))
	for _, retained := range [][32]byte{tagged, wrongDirection} {
		if _, err := worker.restoreDiscoveredRoleWithdrawalProfile(batch, retained); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("changed original or grant action acquired active-only withdrawal selection", err)
		}
	}
}

func TestDirectoryMixedDiscoveredRoleWithdrawalRecognizesExactRoleOriginal(t *testing.T) {
	batch, worker, parent := discoveredRoleWithdrawalCase(t)
	for _, action := range []sso.DirectoryMembershipAction{sso.DirectoryMembershipAdd, sso.DirectoryMembershipRemove} {
		delta, err := sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", string(parent.Scope.GroupID), string(parent.Retained.MemberResourceID), action)
		if err != nil {
			t.Fatal(err)
		}
		batch.Deltas = []sso.DirectoryDelta{delta}
		intent, err := worker.mapping.MapDirectoryMixedDelta(batch)
		if err != nil || len(intent.Children) != 1 {
			t.Fatal(err)
		}
		if got := isDiscoveredWithdrawalIntent(intent.Children[0]); got != (action == sso.DirectoryMembershipRemove) {
			t.Fatal("role withdrawal lost immutable-original recognition", action)
		}
		base := &directorySyncChild{batch: batch, service: &DirectoryGroupSyncService{}}
		role, ok := intent.Children[0].Role()
		if !ok {
			t.Fatal("selected role became an ordinary Group")
		}
		child, err := base.prepareRole(role)
		if err != nil {
			t.Fatal(err)
		}
		if got := child.isDiscoveredWithdrawalChild(); got != (action == sso.DirectoryMembershipRemove) {
			t.Fatal("role child cannot continue its adopted original", action)
		}
	}
}

func TestDirectoryMixedDiscoveredRoleWithdrawalMapsOnlyExactCurrentRoleParent(t *testing.T) {
	batch, worker, parent := discoveredRoleWithdrawalCase(t)
	mapped, selected, err := worker.mapDiscoveredRoleWithdrawal(batch, parent, 3, 7)
	if err != nil || !selected || len(mapped.Children) != 1 || !isDiscoveredWithdrawalIntent(mapped.Children[0]) {
		t.Fatal("exact retained role did not select its own removal", err)
	}
	for name, edit := range map[string]func(*organizationpg.DirectoryTeamInventoryEntry){
		"legacy": func(e *organizationpg.DirectoryTeamInventoryEntry) {
			e.Retained = organizationpg.DirectoryTeamRoleSource{}
		},
		"inactive-parent":  func(e *organizationpg.DirectoryTeamInventoryEntry) { e.Active = false },
		"membership-only":  func(e *organizationpg.DirectoryTeamInventoryEntry) { e.RetainedGrantVersion = 0 },
		"different-grant":  func(e *organizationpg.DirectoryTeamInventoryEntry) { e.RetainedGrantVersion++ },
		"missing-binding":  func(e *organizationpg.DirectoryTeamInventoryEntry) { e.RetainedBindingVersion = 0 },
		"stale-provider":   func(e *organizationpg.DirectoryTeamInventoryEntry) { e.Retained.ProviderVersion++ },
		"stale-mapping":    func(e *organizationpg.DirectoryTeamInventoryEntry) { e.Retained.MappingVersion++ },
		"stale-connection": func(e *organizationpg.DirectoryTeamInventoryEntry) { e.Retained.ConnectionVersion++ },
		"different-role":   func(e *organizationpg.DirectoryTeamInventoryEntry) { e.Retained.RoleID = "other" },
		"different-resource": func(e *organizationpg.DirectoryTeamInventoryEntry) {
			e.Retained.MemberResourceID = "AwMDAwMDAwMDAwMDAwMDAw"
		},
		"different-local-user": func(e *organizationpg.DirectoryTeamInventoryEntry) {
			e.Scope.UserID = "other"
			e.Retained.Scope = e.Scope
		},
		"different-team": func(e *organizationpg.DirectoryTeamInventoryEntry) {
			e.Scope.TeamID = "other"
			e.Retained.Scope = e.Scope
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := parent
			edit(&changed)
			if _, selected, err := worker.mapDiscoveredRoleWithdrawal(batch, changed, 3, 7); err != nil || selected {
				t.Fatal("stale, unmatched or ambiguous retained role authorized removal", err)
			}
		})
	}
}
