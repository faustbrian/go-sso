//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectoryMixedDiscoveredWithdrawalProgressRecoversBeforeNextUser(t *testing.T) {
	j, revision := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	withdrawDiscoveredSource(t, j, revision, false)
	second := j
	second.target = j.users[1]
	withdrawDiscoveredSource(t, second, j.revisions[1], true)
	original, err := x.groups.ObserveDirectorySource(f.ctx, x.scope)
	if err != nil {
		t.Fatal("observe the genuine explicitly withdrawn source Users", err)
	}
	inventory, err := x.groups.ReadDirectoryUserInventory(f.ctx, original, discoveredWithdrawalBudget())
	if err != nil || !inventory.Complete {
		t.Fatal("read the exact native inactive and tombstone revisions", err)
	}
	withdrawals := make(map[string]scimpostgres.DirectoryUserInventoryEntry, 2)
	for _, entry := range inventory.Users {
		if entry.ResourceID == j.users[0] || entry.ResourceID == j.users[1] {
			withdrawals[entry.ResourceID] = entry
		}
	}
	if len(withdrawals) != 2 || withdrawals[j.users[0]].State != scimpostgres.DirectoryMembershipUserInactive ||
		withdrawals[j.users[1]].State != scimpostgres.DirectoryMembershipUserDeleted {
		t.Fatal("progress requires one actual inactive User and one retained tombstone, not omitted resources")
	}
	before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	local := captureDirectoryUserDriftState(t, x, j.generation.ID, x.userID).attribution
	otherBefore := captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[1]).attribution
	if !otherBefore.Membership.ContributionActive || !otherBefore.Membership.Member.Active || !local.Local {
		t.Fatal("both directory contributions and unrelated local membership must exist before discovery")
	}
	loss, fault := providerLossPool(t, f, "UPDATE organization.directory_membership_grants")
	losing := discoveredWithdrawalWorker(t, j, loss, j.config)
	uncertain, err := losing.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		len(uncertain.ChildOutcomes) != 1 || uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown ||
		uncertain.ChildOutcomes[0].Validate() != nil || uncertain.Checkpoint != ([32]byte{}) {
		t.Fatal("lose the actual first discovered withdrawal COMMIT acknowledgement without a successor", err)
	}
	firstChild := uncertain.ChildOutcomes[0].Binding
	firstUser := string(firstChild.UserID)
	if _, ok := withdrawals[firstUser]; !ok || firstChild.OperationID != sso.DirectoryUserDeprovisionOperation().OperationID {
		t.Fatal("discovery selected neither of the exact explicitly withdrawn Users")
	}
	secondUser := j.users[0]
	if secondUser == firstUser {
		secondUser = j.users[1]
	}
	held := captureDirectoryUserDriftState(t, x, j.generation.ID, firstUser)
	secondHeld := captureDirectoryUserDriftState(t, x, j.generation.ID, secondUser).attribution
	if held.generation.State != ssopg.DirectorySyncReconciling || held.generation.Version != before.generation.Version+1 ||
		held.generation.Checkpoint != before.generation.Checkpoint || held.generation.ReadCount != before.generation.ReadCount ||
		held.generation.AppliedCount != before.generation.AppliedCount || held.generation.RejectedCount != before.generation.RejectedCount ||
		held.attribution.Membership.ContributionActive || !secondHeld.Membership.ContributionActive ||
		held.commands != before.commands+1 || held.claims != before.claims+1 {
		t.Fatal("unknown acknowledgement must retain one original and leave the second eligible User untouched")
	}
	retainedDiscoveredWithdrawalDigest(t, j)
	fresh := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	recovered, err := fresh.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
	if err != nil || len(recovered.ChildOutcomes) != 1 || recovered.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		recovered.ChildOutcomes[0].Binding != firstChild {
		t.Fatal("the recreated worker must recover the exact committed original before adopting another eligible User", err)
	}
	assertDiscoveredWithdrawalProgressCheckpoint(t, j, recovered, before.generation.Checkpoint, withdrawals[firstUser])
	settledFirst := captureDirectoryUserDriftState(t, x, j.generation.ID, firstUser)
	secondAfterRecovery := captureDirectoryUserDriftState(t, x, j.generation.ID, secondUser).attribution
	if settledFirst.generation.State != ssopg.DirectorySyncRunning || settledFirst.generation.Version != before.generation.Version+2 ||
		settledFirst.generation.Checkpoint != recovered.Checkpoint || settledFirst.generation.ReadCount != before.generation.ReadCount+1 ||
		settledFirst.generation.AppliedCount != before.generation.AppliedCount+1 || settledFirst.generation.RejectedCount != before.generation.RejectedCount ||
		settledFirst.attribution != held.attribution || secondAfterRecovery != secondHeld ||
		settledFirst.commands != held.commands || settledFirst.claims != held.claims || settledFirst.audits != held.audits || settledFirst.events != held.events {
		t.Fatal("recovery must settle only the first original once without duplicate effects or a second adoption")
	}
	assertDiscoveredWithdrawalProgressCustodyCleared(t, j)
	nextWorker := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	next, err := nextWorker.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
	if err != nil || len(next.ChildOutcomes) != 1 || next.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		next.ChildOutcomes[0].Binding.UserID != identity.UserID(secondUser) || next.ChildOutcomes[0].Binding.CommandID == firstChild.CommandID {
		t.Fatal("the next recreated worker must adopt only the remaining explicitly withdrawn User", err)
	}
	assertDiscoveredWithdrawalProgressCheckpoint(t, j, next, recovered.Checkpoint, withdrawals[secondUser])
	after := captureDirectoryUserDriftState(t, x, j.generation.ID, secondUser)
	firstAfter := captureDirectoryUserDriftState(t, x, j.generation.ID, firstUser).attribution
	localAfter := captureDirectoryUserDriftState(t, x, j.generation.ID, x.userID).attribution
	if after.generation.ID != before.generation.ID || after.generation.Number != before.generation.Number ||
		after.generation.State != ssopg.DirectorySyncRunning || after.generation.Version != before.generation.Version+4 ||
		after.generation.Checkpoint != next.Checkpoint || after.generation.ReadCount != before.generation.ReadCount+2 ||
		after.generation.AppliedCount != before.generation.AppliedCount+2 || after.generation.RejectedCount != before.generation.RejectedCount ||
		after.attribution.Membership.ContributionActive || after.attribution.Membership.Member.Active ||
		firstAfter.Membership != settledFirst.attribution.Membership || firstAfter.Local != settledFirst.attribution.Local || firstAfter.OtherSource != settledFirst.attribution.OtherSource ||
		localAfter.Membership != local.Membership || localAfter.Local != local.Local || localAfter.OtherSource != local.OtherSource ||
		!localAfter.Membership.Member.Active || after.commands != before.commands+2 || after.claims != before.claims+2 {
		t.Fatal("two withdrawals must advance the same generation exactly once each and preserve unrelated local membership")
	}
	assertDiscoveredWithdrawalProgressCustodyCleared(t, j)
	finished := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	assertDiscoveredWithdrawalRefused(t, finished, f.ctx, j.generation.Provider, discoveredWithdrawalBudget(), sso.ErrDirectoryReconciliation)
	assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, secondUser, after)
}

func assertDiscoveredWithdrawalProgressCheckpoint(t *testing.T, j discoveredWithdrawalJourney, result sso.DirectoryApplyResult,
	predecessor [32]byte, entry scimpostgres.DirectoryUserInventoryEntry) {
	t.Helper()
	state := sso.DirectoryUserInactive
	if entry.State == scimpostgres.DirectoryMembershipUserDeleted {
		state = sso.DirectoryUserDeleted
	}
	delta, err := sso.NewDirectoryUserDeprovisionDelta(result.ChildOutcomes[0].Binding.CommandID, entry.ResourceID, string(entry.Revision), state)
	if err != nil {
		t.Fatal(err)
	}
	batch := j.batch
	batch.PredecessorCheckpoint, batch.Deltas = predecessor, []sso.DirectoryDelta{delta}
	checkpoint, err := result.NextCheckpoint(batch)
	if err != nil || checkpoint == ([32]byte{}) || checkpoint == predecessor || checkpoint != result.Checkpoint {
		t.Fatal("withdrawal successor must commit to this exact original source revision and current predecessor", err)
	}
}

func assertDiscoveredWithdrawalProgressCustodyCleared(t *testing.T, j discoveredWithdrawalJourney) {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	var cleared, active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_original IS NULL AND pending_batch IS NULL,
 (SELECT bool_and(status='active') FROM identity.users WHERE tenant_id=$2 AND user_id IN ($3,$4))
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(j.generation.ID), string(x.scope.TenantID), j.users[0], j.users[1]).Scan(&cleared, &active); err != nil || !cleared || !active {
		t.Fatal("settlement must clear confidential pending input without changing either global identity", err)
	}
}
