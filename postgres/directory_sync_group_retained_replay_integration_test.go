//go:build integration

package postgres_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectoryGroupRetainedReplayAfterLaterBatch(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	generation := x.start(t)
	other, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer,
		IdempotencyKey: "retained-independent-group", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent source","members":[{"type":"User","value":"` + x.userID + `"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	otherID := directoryFixtureSCIMID(t, other, 201)
	config := x.workerConfig(t)
	config.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: generation.Provider,
		ConnectionID: x.scope.ConnectionID, MappingVersion: generation.MappingVersion,
		Groups: []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam},
			{GroupID: otherID, TeamID: directoryTestTeam}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: identity.UserID(x.userID)}}})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := x.sync.WithGroupEdges(config)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := worker.ForGeneration(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	firstBatch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	first, err := ordinary.ApplyDirectoryDelta(f.ctx, firstBatch)
	if err != nil || len(first.ChildOutcomes) != 1 || first.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("first actual registered Group child did not commit", err)
	}
	firstCheckpoint, err := first.NextCheckpoint(firstBatch)
	if err != nil {
		t.Fatal(err)
	}
	generation = directoryContributorStatus(t, x, generation.ID)
	secondBatch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	secondBatch.Deltas[0], err = sso.NewDirectoryGroupMembershipDelta(commandID(t), otherID, x.userID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ordinary.ApplyDirectoryDelta(f.ctx, secondBatch)
	if err != nil || len(second.ChildOutcomes) != 1 || second.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("second actual registered Group child did not commit", err)
	}
	current := directoryContributorStatus(t, x, generation.ID)
	if current.State != ssopg.DirectorySyncRunning || current.AppliedCount != 2 || current.ReadCount != 2 ||
		current.Checkpoint != second.Checkpoint || current.Checkpoint == firstCheckpoint {
		t.Fatal("two independent originals did not advance the exact generation")
	}
	effects, protected := directoryContributorEffects(t, x), directoryContributorProtectedState(t, x)
	unchanged := func() bool {
		t.Helper()
		return directoryContributorStatus(t, x, generation.ID) == current &&
			directoryContributorEffects(t, x) == effects && directoryContributorProtectedState(t, x) == protected
	}
	if out, err := ordinary.ApplyDirectoryDelta(f.ctx, firstBatch); err == nil || out.Checkpoint != ([32]byte{}) || !unchanged() {
		t.Fatal("ordinary replay profile changed its closed checkpoint behavior", err)
	}
	selected, err := worker.ForGenerationWithRetainedGroupReplay(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		replayed, err := selected.ApplyDirectoryDelta(f.ctx, firstBatch)
		if err != nil || !reflect.DeepEqual(replayed, first) || replayed.Checkpoint != firstCheckpoint || !unchanged() {
			t.Fatal("first original was replaced by the later checkpoint or repeated effects", err)
		}
	}
	for name, change := range map[string]func(*sso.DirectoryDeltaBatch){
		"foreign tenant":       func(b *sso.DirectoryDeltaBatch) { b.TenantID = "other-tenant" },
		"foreign organization": func(b *sso.DirectoryDeltaBatch) { b.OrganizationID = "other-organization" },
		"foreign connection":   func(b *sso.DirectoryDeltaBatch) { b.ConnectionID = "other-connection" },
		"foreign provider":     func(b *sso.DirectoryDeltaBatch) { b.ProviderID = "other-provider" },
		"stale mapping":        func(b *sso.DirectoryDeltaBatch) { b.MappingVersion++ },
		"foreign generation":   func(b *sso.DirectoryDeltaBatch) { b.Generation++ },
		"altered predecessor":  func(b *sso.DirectoryDeltaBatch) { b.PredecessorCheckpoint[0]++ },
		"multiple children":    func(b *sso.DirectoryDeltaBatch) { b.Deltas = append(b.Deltas, secondBatch.Deltas[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			changed, err := firstBatch.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			change(&changed)
			if out, err := selected.ApplyDirectoryDelta(f.ctx, changed); err == nil || out.Checkpoint != ([32]byte{}) || !unchanged() {
				t.Fatal("altered or foreign original gained retained disclosure", err)
			}
		})
	}
	deniedConfig := config
	deniedConfig.Authorization = directoryServicePolicy(func(authorization.DecisionContext) bool { return false })
	deniedWorker, err := x.sync.WithGroupEdges(deniedConfig)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := deniedWorker.ForGenerationWithRetainedGroupReplay(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := denied.ApplyDirectoryDelta(f.ctx, firstBatch); err == nil || out.Checkpoint != ([32]byte{}) || !unchanged() {
		t.Fatal("retained receipt bypassed current query authorization", err)
	}
	foreign, err := worker.ForGenerationWithRetainedGroupReplay(commandID(t))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := foreign.ApplyDirectoryDelta(f.ctx, firstBatch); err == nil || out.Checkpoint != ([32]byte{}) || !unchanged() {
		t.Fatal("another generation disclosed the original receipt", err)
	}
	canceled, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: current.ID,
		ExpectedVersion: current.Version, Key: directoryGenerationKey(t, "retained-replay-cancel")})
	if err != nil || canceled.Completion.Outcome != identity.CommitOutcomeCommitted || canceled.Generation.State != ssopg.DirectorySyncCanceled {
		t.Fatal("close the genuine generation through its original owner", err)
	}
	current = canceled.Generation
	if out, err := selected.ApplyDirectoryDelta(f.ctx, firstBatch); err == nil || out.Checkpoint != ([32]byte{}) || !unchanged() {
		t.Fatal("inactive generation disclosed or rewrote historical success", err)
	}
	var _ sso.DirectorySyncContributor = selected
	var _ context.Context = f.ctx
}
