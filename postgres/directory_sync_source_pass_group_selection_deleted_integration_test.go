//go:build integration

package postgres_test

import (
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// go-scim's User DELETE tombstones the User but leaves its Group references.
// A Group that still lists that User must not block the positive Groups lane:
// the Users lane deprovisions the deleted User, so the selector skips the edge
// and selects every other member. The unit tests cover the expired tombstone
// that still refuses the page.
func TestNativeDirectorySourcePassGroupSelectionSkipsDeletedMember(t *testing.T) {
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
	// The ordinary Group lists users[1]. Delete that User through public
	// SCIM; the Group keeps its reference at the source.
	deletedUser := j.users[1]
	deleted, err := j.fixture.native.Execute(f.ctx, scim.Request{
		Operation: scim.UserDelete, Credential: j.fixture.bearer, ResourceID: deletedUser, IfMatch: j.revisions[1],
	})
	if err != nil || deleted.Status != 204 {
		t.Fatal("delete the ordinary Group's member through public SCIM", err)
	}
	// The inherited baseline Group lists a third User whose state the source
	// never proved, which refuses the page; retire it.
	baseline, err := j.fixture.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet,
		Credential: j.fixture.bearer, ResourceID: j.fixture.groupID})
	if err != nil || baseline.Status != 200 || baseline.ETag == "" {
		t.Fatal("read the inherited baseline Group", err)
	}
	if retired, err := j.fixture.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupDelete,
		Credential: j.fixture.bearer, ResourceID: j.fixture.groupID, IfMatch: baseline.ETag}); err != nil || retired.Status != 204 {
		t.Fatal("retire the inherited baseline Group", err)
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
	tombstoned := false
	for _, user := range terminal.Users {
		tombstoned = tombstoned || user.ResourceID == deletedUser && user.State == scimpostgres.DirectoryMembershipUserDeleted
	}
	if !tombstoned {
		t.Fatal("the User traversal did not retain the deleted member's tombstone")
	}
	sealed, err := j.config.Source.SealDirectoryUserInventoryTerminal(f.ctx, terminal.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sealed)
	page, reads, err := j.config.Source.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, sealed, groupBudget)
	if err != nil || !page.Complete {
		t.Fatal("select the complete original Group page", err)
	}
	listed := false
	for _, group := range page.Groups {
		for _, member := range group.Members {
			listed = listed || !group.Deleted && member.ResourceID == deletedUser
		}
	}
	if !listed {
		t.Fatal("the source page no longer lists the deleted member")
	}
	budget := ssopg.DirectoryGroupInventoryDriftPageBudget{GroupBudget: groupBudget, UserBudget: scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}, MaximumEdges: 128}
	before := captureDirectoryMixedDriftState(t, j)
	deltas, err := ssopg.DirectorySourcePassGroupSelectionForTest(f.ctx, worker, generation, bindings, sealed, page, reads, budget)
	if err != nil || len(deltas) != 1 {
		t.Fatal("a Group with one deleted member refused the page or selected it", len(deltas), err)
	}
	member, err := deltas[0].GroupMembership()
	if err != nil || member.MemberID != j.users[0] || member.Action != sso.DirectoryMembershipAdd {
		t.Fatal("selection did not keep only the active member's add", err)
	}
	for _, delta := range deltas {
		if m, err := delta.GroupMembership(); err == nil && m.MemberID == deletedUser {
			t.Fatal("the deleted member received a membership add")
		}
	}
	if captureDirectoryMixedDriftState(t, j) != before {
		t.Fatal("positive selection changed native generation, grants, receipts or events")
	}
}
