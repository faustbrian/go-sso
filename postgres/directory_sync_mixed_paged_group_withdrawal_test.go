package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

type pagedDiscoveredGroupWithdrawalConsumer interface {
	ApplyPagedDiscoveredGroupWithdrawal(context.Context, sso.ProviderID, uint16, uint16) (sso.DirectoryApplyResult, error)
}

func TestDirectoryMixedPagedGroupWithdrawalRestoresOnlyExactOrdinaryProfile(t *testing.T) {
	batch, groups, member := retainedMemberInventoryCase(t)
	batch.Generation, batch.PredecessorCheckpoint = 1, [32]byte{1}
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
	worker := &DirectoryMixedSyncService{mapping: mapping, core: &DirectoryGroupSyncService{}}
	intent, mapped, err := worker.mapDiscoveredGroupWithdrawal(batch, member, 3, 7)
	if err != nil || !mapped {
		t.Fatal(err)
	}
	batch = intent.Source
	commitment, err := batch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	plain := directoryMixedCommitment(commitment, intent.Children)
	tagged := directoryDiscoveredGroupWithdrawalCommitment(plain)
	worker.activeGroupWithdrawal = true
	legacy, err := worker.restoreDiscoveredWithdrawalProfile(batch, plain)
	if err != nil || legacy.activeGroupWithdrawal || legacy.activeRoleWithdrawal || legacy.core != worker.core {
		t.Fatal("entrypoint relabeled a legacy original", err)
	}
	worker.activeGroupWithdrawal = false
	restored, err := worker.restoreDiscoveredWithdrawalProfile(batch, tagged)
	if err != nil || !restored.activeGroupWithdrawal || restored.activeRoleWithdrawal || !restored.discoveredWithdrawal || !restored.core.memberSourceProvenance || restored.core == worker.core {
		t.Fatal("sealed ordinary selection lost its active-only or member-source profile", err)
	}
	if _, wrapped := restored.core.config.ApplyAuthorization.(directoryDiscoveredGroupWithdrawalAuthorization); !wrapped {
		t.Fatal("public original resume omitted retained-member inventory permission")
	}
	for _, unknown := range [][32]byte{{}, commitment, directoryDiscoveredRoleWithdrawalCommitment(plain)} {
		if _, err := worker.restoreDiscoveredWithdrawalProfile(batch, unknown); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("ordinary original accepted a different profile commitment", err)
		}
	}
	roleBatch, roleWorker, roleParent := discoveredRoleWithdrawalCase(t)
	delta, err := sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", string(roleParent.Scope.GroupID), string(roleParent.Retained.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	roleBatch.Deltas = []sso.DirectoryDelta{delta}
	roleMapped, err := roleWorker.mapping.MapDirectoryMixedDelta(roleBatch)
	if err != nil {
		t.Fatal(err)
	}
	roleCommitment, err := roleBatch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	rolePlain := directoryMixedCommitment(roleCommitment, roleMapped.Children)
	role, err := roleWorker.restoreDiscoveredWithdrawalProfile(roleBatch, directoryDiscoveredRoleWithdrawalCommitment(rolePlain))
	if err != nil || !role.activeRoleWithdrawal || role.activeGroupWithdrawal {
		t.Fatal("ordinary dispatcher changed incumbent role original selection", err)
	}
	if _, err := roleWorker.restoreDiscoveredWithdrawalProfile(roleBatch, directoryDiscoveredGroupWithdrawalCommitment(rolePlain)); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("role original selected ordinary-only Work", err)
	}
}

func TestDirectoryMixedPagedGroupWithdrawalRequiresRetainedOwnerAndBoundedBudget(t *testing.T) {
	for _, worker := range []*DirectoryMixedSyncService{nil, {}, {core: &DirectoryGroupSyncService{}, custody: &directoryMixedCustody{}}} {
		consumer, ok := any(worker).(pagedDiscoveredGroupWithdrawalConsumer)
		if !ok {
			t.Fatal("native mixed consumer cannot discover a bounded paged Group withdrawal")
		}
		for _, budget := range [][2]uint16{{0, 1}, {1, 0}, {129, 1}, {1, 129}, {1, 1}, {128, 128}} {
			result, err := consumer.ApplyPagedDiscoveredGroupWithdrawal(context.Background(), "provider", budget[0], budget[1])
			if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
				t.Fatal("invalid owner or page budget admitted Group discovery", budget, err)
			}
		}
	}
}
