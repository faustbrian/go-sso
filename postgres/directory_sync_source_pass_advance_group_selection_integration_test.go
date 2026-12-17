//go:build integration

package postgres_test

import (
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySourcePassGroupSelectionUsesActualTerminalPageAndOriginalEvidence(t *testing.T) {
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil || len(history) == 0 {
		t.Fatal(err)
	}
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	f := j.fixture.provider.f
	worker := j.worker(t, f.pool)
	users := j.request
	users.Deltas = users.Deltas[:2]
	if result, err := worker.ApplyGeneration(f.ctx, users); err != nil || len(result.ChildOutcomes) != 2 {
		t.Fatal("settle only genuine native User prerequisites", err)
	}
	// The base fixture's unrelated Group references a third, unmapped User, so
	// the positive selector must refuse any page that carries its edge. Retire
	// only that Group through native CRUD before observing the original epoch.
	baseline, err := j.fixture.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet,
		Credential: j.fixture.bearer, ResourceID: j.fixture.groupID})
	if err != nil || baseline.Status != 200 || baseline.ETag == "" {
		t.Fatal("read the inherited baseline Group with its actual deletion precondition", err)
	}
	if deleted, err := j.fixture.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupDelete,
		Credential: j.fixture.bearer, ResourceID: j.fixture.groupID, IfMatch: baseline.ETag}); err != nil || deleted.Status != 204 {
		t.Fatal("retire only the inherited unrelated Group through native CRUD", err)
	}
	generation, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	scope := scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID, ProviderID: string(generation.Provider), ConnectionID: j.scope.ConnectionID}
	original, err := j.config.Source.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	groupBudget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	terminal, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, original, groupBudget)
	if err != nil || !terminal.Complete {
		t.Fatal("exhaust real User traversal before selecting Groups", err)
	}
	sealed, err := j.config.Source.SealDirectoryUserInventoryTerminal(f.ctx, terminal.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sealed)
	page, reads, err := j.config.Source.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, sealed, groupBudget)
	if err != nil || !page.Complete || page.Next != (scimpostgres.DirectoryGroupInventoryPageCursor{}) {
		t.Fatal("select complete original Group page without substituting a successor", err)
	}
	// The retired Group stays on the page as an explicit tombstone.
	var live []scimpostgres.DirectoryGroupInventoryEntry
	for _, group := range page.Groups {
		if group.Deleted {
			if group.ResourceID != j.fixture.groupID || len(group.Members) != 0 {
				t.Fatal("tombstone was not the retired baseline Group")
			}
			continue
		}
		live = append(live, group)
	}
	if len(page.Groups) != 3 || len(live) != 2 {
		t.Fatal("original Group page did not hold both mapped Groups and the retired tombstone", len(page.Groups), len(live))
	}
	budget := ssopg.DirectoryGroupInventoryDriftPageBudget{GroupBudget: groupBudget, UserBudget: scim.SnapshotBudget{Resources: 2, Bytes: 1 << 20}, MaximumEdges: 2}
	before := captureDirectoryMixedDriftState(t, j)
	deltas, err := ssopg.DirectorySourcePassGroupSelectionForTest(f.ctx, worker, generation, bindings, sealed, page, reads, budget)
	if err != nil || len(deltas) != 2 {
		t.Fatal("actual original Group page did not select both eligible typed children", err)
	}
	for i, delta := range deltas {
		member, err := delta.GroupMembership()
		if err != nil || member.GroupID != live[i].ResourceID || member.MemberID != live[i].Members[0].ResourceID {
			t.Fatal("selection changed actual native Group/direct-member order", err)
		}
	}
	budget.UserBudget.Resources, budget.MaximumEdges = 128, 128
	retry, err := ssopg.DirectorySourcePassGroupSelectionForTest(f.ctx, worker, generation, bindings, sealed, page, reads, budget)
	if err != nil || !reflect.DeepEqual(retry, deltas) {
		t.Fatal("larger retry budgets changed deterministic original children", err)
	}
	budget.UserBudget.Resources = 1
	if partial, err := ssopg.DirectorySourcePassGroupSelectionForTest(f.ctx, worker, generation, bindings, sealed, page, reads, budget); err == nil || partial != nil {
		t.Fatal("truncated targeted User evidence returned a prefix or no-op", err)
	}
	if captureDirectoryMixedDriftState(t, j) != before {
		t.Fatal("positive selection changed native generation, grants, receipts or events")
	}
}
