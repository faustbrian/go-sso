//go:build integration

package postgres_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestManagedSCIMGroupRepairParentRecoversRegisteredSSOChild(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	generation := x.start(t)
	worker := x.worker(t, x.sync)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_memberships
 (tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
 SELECT tenant_id,organization_id,$3,user_id,'active',1,version
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$4`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), directoryTestTeam, x.userID); err != nil {
		t.Fatal("establish an independent preexisting local membership", err)
	}
	mapping := scimorganization.DirectoryMappingConfig{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID,
		ProviderID: generation.Provider, ConnectionID: x.scope.ConnectionID, MappingVersion: generation.MappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: identity.UserID(x.userID)}}}
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	other, err := x.managed.ExecuteManagedAdmittedGroupCreate(f.ctx, x.scope.TenantID, scim.Request{Operation: scim.GroupCreate, Credential: x.created.Bearer,
		IdempotencyKey: "repair-independent-group", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent source","members":[{"type":"User","value":"` + x.userID + `"}]}`)}, scim.DefaultGroupMembers, admit)
	if err != nil {
		t.Fatal(err)
	}
	otherID := directoryFixtureSCIMID(t, other, http.StatusCreated)
	controlMapping := mapping
	controlMapping.Groups = []scimorganization.DirectoryGroupTeamMapping{{GroupID: otherID, TeamID: directoryTestTeam}}
	controlConfig := x.workerConfig(t)
	controlConfig.Mapping, err = scimorganization.NewDirectoryMapper(controlMapping)
	if err != nil {
		t.Fatal(err)
	}
	control, err := x.sync.WithGroupEdges(controlConfig)
	if err != nil {
		t.Fatal(err)
	}
	controlBatch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	controlBatch.Deltas[0], err = sso.NewDirectoryGroupMembershipDelta(commandID(t), otherID, x.userID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := control.Apply(f.ctx, generation.ID, controlBatch); err != nil || len(out.ChildOutcomes) != 1 || out.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish a different-source grant through its actual registered owner", err)
	}
	generation = directoryContributorStatus(t, x.directoryGroupApplyFixture, generation.ID)
	auth, csrf, keys := managedSCIMGroupParentCookie(t, x)
	selectRepair := func(batch sso.DirectoryDeltaBatch, contributor sso.DirectorySyncContributor) *scimpg.ManagedConnectionCookieReconciler {
		t.Helper()
		r, err := scimpg.NewManagedConnectionCookieGroupMembershipRepairReconciler(x.managed, keys, mapping,
			scimpg.ManagedConnectionGroupRepairConfig{GenerationID: generation.ID, Batch: batch, Contributor: contributor})
		if err != nil {
			t.Fatal("select the exact Group source-repair parent", err)
		}
		return r
	}
	contributor, err := worker.ForGeneration(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	selector := scim.ConnectionReconcileRequest{ConnectionID: x.created.Connection.Scope().ProviderConnectionID,
		ExpectedVersion: x.created.Connection.Version(), Mode: scim.ConnectionReconcileApply, Limit: 1}
	call := func(r *scimpg.ManagedConnectionCookieReconciler, key identity.IdempotencyKey) (scim.ConnectionReconcileResult, error) {
		return r.ConnectionReconcileCookie(f.ctx, auth, csrf, key, selector)
	}
	protected := directoryContributorProtectedState(t, x.directoryGroupApplyFixture)
	projections := managedSCIMGroupParentProjectionState(t, x)
	before := directoryContributorEffects(t, x.directoryGroupApplyFixture)
	// This local fault runs after the genuine target source INSERT, inside the
	// registered child's transaction. It seeds no successful effect or receipt.
	if _, err := f.pool.Raw().Exec(f.ctx, fmt.Sprintf(`CREATE SEQUENCE organization.group_repair_rollback_probe;
 CREATE FUNCTION organization.group_repair_rollback() RETURNS trigger
 LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('organization.group_repair_rollback_probe'); RAISE EXCEPTION 'selected Group repair rollback'; END $$;
 CREATE TRIGGER group_repair_rollback AFTER INSERT ON organization.directory_team_grants
 FOR EACH ROW WHEN (NEW.group_id='%s') EXECUTE FUNCTION organization.group_repair_rollback()`, x.groupID)); err != nil {
		t.Fatal(err)
	}
	rollbackBatch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	rollbackKey := directoryGenerationKey(t, "managed-scim-group-repair-rollback")
	if out, err := call(selectRepair(rollbackBatch, contributor), rollbackKey); err == nil || out != (scim.ConnectionReconcileResult{}) || directoryContributorEffects(t, x.directoryGroupApplyFixture) != before {
		t.Fatal("registered child rollback exposed success or retained source effects", err)
	}
	// PostgreSQL sequence advancement survives transaction rollback, proving
	// the genuine source INSERT reached its AFTER trigger before it failed.
	var reachedAfterInsert bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT is_called FROM organization.group_repair_rollback_probe`).Scan(&reachedAfterInsert); err != nil || !reachedAfterInsert {
		t.Fatal("rollback proof did not reach the actual registered source write", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER group_repair_rollback ON organization.directory_team_grants; DROP FUNCTION organization.group_repair_rollback(); DROP SEQUENCE organization.group_repair_rollback_probe`); err != nil {
		t.Fatal(err)
	}
	if out, err := call(selectRepair(rollbackBatch, contributor), rollbackKey); err == nil || out != (scim.ConnectionReconcileResult{}) || directoryContributorEffects(t, x.directoryGroupApplyFixture) != before {
		t.Fatal("aborted original child was replaced with a successful fresh command", err)
	}
	batch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	key := directoryGenerationKey(t, "managed-scim-group-repair-original")
	lossPool, fault := providerLossPool(t, f, "SET state='reconciling',pending_batch")
	lossProvider, err := ssopg.NewProviderService(lossPool, x.provider.config, x.admin, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lossProvider, err = lossProvider.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lossSync, err := lossProvider.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	lossContributor, err := x.worker(t, lossSync).ForGeneration(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := call(selectRepair(batch, lossContributor), key); err == nil || out != (scim.ConnectionReconcileResult{}) || !fault.seen.Load() || !fault.lost.Load() {
		t.Fatal("lost genuine SSO child COMMIT acknowledgement exposed successful repair", err)
	}
	committed := directoryContributorEffects(t, x.directoryGroupApplyFixture)
	first, err := call(selectRepair(batch, contributor), key)
	if err != nil || first.Counts != (scim.ConnectionReconcileCounts{Update: 1}) || first.Examined != 1 || first.NextCursor != "" {
		t.Fatal("original Group-add parent did not recover its registered child", err)
	}
	for range 2 {
		if out, err := call(selectRepair(batch, contributor), key); err != nil || out != first || directoryContributorEffects(t, x.directoryGroupApplyFixture) != committed {
			t.Fatal("same-key repair replay changed the original result or repeated effects", err)
		}
	}
	changed := batch
	changed.PredecessorCheckpoint[0] ^= 1
	if out, err := call(selectRepair(changed, contributor), key); err == nil || out != (scim.ConnectionReconcileResult{}) {
		t.Fatal("changed source checkpoint reinterpreted the original parent")
	}
	if directoryContributorProtectedState(t, x.directoryGroupApplyFixture) != protected || managedSCIMGroupParentProjectionState(t, x) != projections {
		t.Fatal("repair changed local/different-source grants, identities or projections")
	}
	browser := managedSCIMGroupRepairBrowser(t, x, auth, csrf, keys)
	status, err := browser.Status(f.ctx, generation.ID)
	if err != nil || status.AppliedCount != 2 || status.Checkpoint == generation.Checkpoint || status.State != ssopg.DirectorySyncRunning {
		t.Fatal("repair lost the original native SSO checkpoint", err)
	}
	inSync := x.batch(t, status, sso.DirectoryMembershipAdd)
	if out, err := call(selectRepair(inSync, contributor), directoryGenerationKey(t, "managed-scim-group-repair-in-sync")); err == nil || out != (scim.ConnectionReconcileResult{}) || directoryContributorEffects(t, x.directoryGroupApplyFixture) != committed {
		t.Fatal("in-sync source was reasserted as a reconciliation update", err)
	}
	// Retire the same source through its actual owners, then prove a retained
	// source tombstone can be repaired without replacing its source-row epoch.
	managedSCIMGroupRepairSourceMembers(t, x, false)
	remove := x.batch(t, status, sso.DirectoryMembershipRemove)
	if out, err := worker.Apply(f.ctx, generation.ID, remove); err != nil || len(out.ChildOutcomes) != 1 || out.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create retained source tombstone through registered SSO withdrawal", err)
	}
	status, err = browser.Status(f.ctx, generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	managedSCIMGroupRepairSourceMembers(t, x, true)
	repair := x.batch(t, status, sso.DirectoryMembershipAdd)
	repairKey := directoryGenerationKey(t, "managed-scim-group-repair-tombstone")
	if out, err := call(selectRepair(repair, contributor), repairKey); err != nil || out.Counts != (scim.ConnectionReconcileCounts{Update: 1}) || out.Examined != 1 {
		t.Fatal("retained inactive source did not receive its original repair", err)
	}
	afterRepair := directoryContributorEffects(t, x.directoryGroupApplyFixture)
	if out, err := call(selectRepair(repair, contributor), repairKey); err != nil || out.Counts != (scim.ConnectionReconcileCounts{Update: 1}) || directoryContributorEffects(t, x.directoryGroupApplyFixture) != afterRepair {
		t.Fatal("retained source repair replay repeated effects", err)
	}
	var active bool
	var version string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version::text FROM organization.directory_team_grants WHERE tenant_id=$1 AND group_id=$2`, string(x.scope.TenantID), x.groupID).Scan(&active, &version); err != nil || !active || version != "3" {
		t.Fatal("source repair replaced or lost its retained epoch", err)
	}
	if directoryContributorProtectedState(t, x.directoryGroupApplyFixture) != protected {
		t.Fatal("tombstone repair overwrote unrelated authority")
	}
}

func managedSCIMGroupRepairSourceMembers(t *testing.T, x managedDirectoryDeletionFixture, present bool) {
	t.Helper()
	f := x.provider.f
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	current, err := x.managed.ExecuteManagedAdmittedGroupRead(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.GroupGet, Credential: x.created.Bearer, ResourceID: x.groupID}, scim.DefaultGroupMembers, admit)
	if err != nil || current.Status != http.StatusOK {
		t.Fatal("read genuine managed Group precondition", err)
	}
	members := "[]"
	if present {
		members = fmt.Sprintf(`[{"type":"User","value":%q}]`, x.userID)
	}
	body := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Directory group","members":%s}`, members)
	// This native conditional replacement is deliberately headerless: its
	// canonical original and If-Match, not a caller key, own retry identity.
	changed, err := x.managed.ExecuteManagedAdmittedGroupReplace(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.GroupReplace, Credential: x.created.Bearer, ResourceID: x.groupID, IfMatch: current.ETag,
			ContentType: "application/scim+json", Body: []byte(body)}, scim.DefaultGroupMembers, admit)
	if err != nil || changed.Status != http.StatusOK {
		t.Fatal("change genuine managed source membership", err)
	}
}

func managedSCIMGroupRepairBrowser(t *testing.T, x managedDirectoryDeletionFixture, auth organization.Authentication, csrf session.CSRFToken, keys []session.CSRFKey) *ssopg.DirectorySyncService {
	t.Helper()
	browser, err := ssopg.NewDirectorySyncBrowserService(x.provider.f.pool, x.provider.config, ssopg.DirectorySyncBrowserConfig{
		TenantID: x.scope.TenantID, Cookie: auth.Bearer, CSRF: csrf, CSRFKeys: keys, Network: "127.0.0.1",
		OrganizationID: string(x.scope.OrganizationID), ConnectionID: x.scope.ConnectionID, Authority: managedDirectoryAdminPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	return browser
}
