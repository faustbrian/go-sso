//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestManagedSCIMGroupWithdrawalParentRecoversRegisteredSSOChild(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	generation := x.start(t)
	worker := x.worker(t, x.sync)
	add := x.batch(t, generation, sso.DirectoryMembershipAdd)
	if result, err := worker.Apply(f.ctx, generation.ID, add); err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish exact target source through its actual registered owner", err)
	}
	generation = directoryContributorStatus(t, x.directoryGroupApplyFixture, generation.ID)
	// This initial local contribution is independent of every directory grant;
	// no expected reconciliation effect, receipt or successful result is seeded.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_memberships
 (tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
 SELECT tenant_id,organization_id,$3,user_id,'active',1,version
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$4`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), directoryTestTeam, x.userID); err != nil {
		t.Fatal("establish preexisting independent local team membership", err)
	}
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	other, err := x.managed.ExecuteManagedAdmittedGroupCreate(f.ctx, x.scope.TenantID, scim.Request{Operation: scim.GroupCreate, Credential: x.created.Bearer,
		IdempotencyKey: "parent-independent-group", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent source","members":[{"type":"User","value":"` + x.userID + `"}]}`)}, scim.DefaultGroupMembers, admit)
	if err != nil {
		t.Fatal("create genuine independent source Group", err)
	}
	otherID := directoryFixtureSCIMID(t, other, 201)
	mapping := scimorganization.DirectoryMappingConfig{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: generation.Provider,
		ConnectionID: x.scope.ConnectionID, MappingVersion: generation.MappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: otherID, TeamID: directoryTestTeam}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: identity.UserID(x.userID)}}}
	config := x.workerConfig(t)
	config.Mapping, err = scimorganization.NewDirectoryMapper(mapping)
	if err != nil {
		t.Fatal(err)
	}
	control, err := x.sync.WithGroupEdges(config)
	if err != nil {
		t.Fatal(err)
	}
	controlBatch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	controlBatch.Deltas[0], err = sso.NewDirectoryGroupMembershipDelta(commandID(t), otherID, x.userID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := control.Apply(f.ctx, generation.ID, controlBatch); err != nil || len(out.ChildOutcomes) != 1 || out.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish independent source grant through actual registered Work", err)
	}
	generation = directoryContributorStatus(t, x.directoryGroupApplyFixture, generation.ID)
	mapping.Groups[0].GroupID = x.groupID
	remove := x.batch(t, generation, sso.DirectoryMembershipRemove)
	contributor, err := worker.ForGeneration(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	selection := scimpostgres.ManagedConnectionGroupWithdrawalConfig{GenerationID: generation.ID, Batch: remove, Contributor: contributor}
	auth, csrf, keys := managedSCIMGroupParentCookie(t, x)
	selected := func(c scimpostgres.ManagedConnectionGroupWithdrawalConfig) *scimpostgres.ManagedConnectionCookieReconciler {
		t.Helper()
		reconciler, err := scimpostgres.NewManagedConnectionCookieGroupMembershipWithdrawalReconciler(x.managed, keys, mapping, c)
		if err != nil {
			t.Fatal("select exact Group source withdrawal parent", err)
		}
		return reconciler
	}
	selector := scim.ConnectionReconcileRequest{ConnectionID: x.created.Connection.Scope().ProviderConnectionID,
		ExpectedVersion: x.created.Connection.Version(), Mode: scim.ConnectionReconcileApply, Limit: 1}
	key := directoryGenerationKey(t, "managed-scim-group-present-denial")
	call := func(r *scimpostgres.ManagedConnectionCookieReconciler, request scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
		return r.ConnectionReconcileCookie(f.ctx, auth, csrf, key, request)
	}
	ordinary, err := scimpostgres.NewManagedConnectionCookieReconciler(x.managed, keys)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := call(ordinary, selector); err == nil || out != (scim.ConnectionReconcileResult{}) {
		t.Fatal("ordinary dry-run profile acquired Group Apply")
	}
	before := directoryContributorEffects(t, x.directoryGroupApplyFixture)
	if out, err := call(selected(selection), selector); err == nil || out != (scim.ConnectionReconcileResult{}) || directoryContributorEffects(t, x.directoryGroupApplyFixture) != before {
		t.Fatal("present source edge admitted Group withdrawal or exposed success", err)
	}
	current, err := x.managed.ExecuteManagedAdmittedGroupRead(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.GroupGet, Credential: x.created.Bearer, ResourceID: x.groupID}, scim.DefaultGroupMembers, admit)
	if err != nil || current.Status != 200 {
		t.Fatal("read actual target Group precondition", err)
	}
	changed, err := x.managed.ExecuteManagedAdmittedGroupPatch(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.GroupPatch, Credential: x.created.Bearer, ResourceID: x.groupID, IfMatch: current.ETag,
			ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members"}]}`)}, scim.DefaultGroupMembers, admit)
	if err != nil || changed.Status != 200 {
		t.Fatal("establish genuine source withdrawal through native Group command", err)
	}
	key = directoryGenerationKey(t, "managed-scim-group-original")
	protected := directoryContributorProtectedState(t, x.directoryGroupApplyFixture)
	projections := managedSCIMGroupParentProjectionState(t, x)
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
	uncertain := selection
	uncertain.Contributor = lossContributor
	if out, err := call(selected(uncertain), selector); err == nil || out != (scim.ConnectionReconcileResult{}) || !fault.seen.Load() || !fault.lost.Load() {
		t.Fatal("lost actual SSO child COMMIT acknowledgement looked like successful Group Apply", err)
	}
	committed := directoryContributorEffects(t, x.directoryGroupApplyFixture)
	first, err := call(selected(selection), selector)
	if err != nil || first.Validate(selector, scim.DefaultLimits()) != nil || first.Counts != (scim.ConnectionReconcileCounts{Remove: 1}) || first.Examined != 1 || first.NextCursor != "" {
		t.Fatal("original parent did not recover exact registered Group source withdrawal", err)
	}
	if directoryContributorEffects(t, x.directoryGroupApplyFixture) != committed || directoryContributorProtectedState(t, x.directoryGroupApplyFixture) != protected || managedSCIMGroupParentProjectionState(t, x) != projections {
		t.Fatal("Group recovery repeated effects or overwrote local/different-source/projection state")
	}
	for range 2 {
		if out, err := call(selected(selection), selector); err != nil || out != first || directoryContributorEffects(t, x.directoryGroupApplyFixture) != committed {
			t.Fatal("exact parent retry lost original Group result or child custody", err)
		}
	}
	altered := selection
	altered.Batch.PredecessorCheckpoint[0] ^= 1
	if out, err := call(selected(altered), selector); err == nil || out != (scim.ConnectionReconcileResult{}) {
		t.Fatal("changed source checkpoint reinterpreted the original parent key")
	}
	for _, edit := range []func(*scim.ConnectionReconcileRequest){
		func(r *scim.ConnectionReconcileRequest) { r.Cursor = "other-cursor" },
		func(r *scim.ConnectionReconcileRequest) { r.Limit = 2 },
	} {
		request := selector
		edit(&request)
		if out, err := call(selected(selection), request); err == nil || out != (scim.ConnectionReconcileResult{}) {
			t.Fatal("changed cursor/page escaped the exact original selection")
		}
	}
	var parents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-reconcile-apply' AND state='committed'`).Scan(&parents); err != nil || parents != 1 {
		t.Fatal("Group withdrawal did not retain exactly one genuine parent", parents, err)
	}
	browser, err := ssopg.NewDirectorySyncBrowserService(f.pool, x.provider.config, ssopg.DirectorySyncBrowserConfig{
		TenantID: x.scope.TenantID, Cookie: auth.Bearer, CSRF: csrf, CSRFKeys: keys, Network: "127.0.0.1",
		OrganizationID: string(x.scope.OrganizationID), ConnectionID: x.scope.ConnectionID, Authority: managedDirectoryAdminPolicy{}})
	if err != nil {
		t.Fatal("select current original cookie-bound generation observer", err)
	}
	status, err := browser.Status(f.ctx, generation.ID)
	if err != nil {
		t.Fatal("observe original generation with its selected cookie authority", err)
	}
	if status.AppliedCount != 3 || status.Checkpoint == generation.Checkpoint || status.State != ssopg.DirectorySyncRunning || directoryContributorEffects(t, x.directoryGroupApplyFixture) != committed {
		t.Fatal("parent recovery did not retain the actual SSO source checkpoint")
	}
}

func managedSCIMGroupParentCookie(t *testing.T, x managedDirectoryDeletionFixture) (organization.Authentication, session.CSRFToken, []session.CSRFKey) {
	t.Helper()
	f := x.provider.f
	steps, err := (sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 701}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	key, err := session.NewCSRFKey(1, []byte("managed-group-parent-test-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	const actor = "AAAAAAAAAAAAAAAAAAAAAg"
	state, err := token.Digest(key, session.CSRFBinding{TenantID: x.scope.TenantID, SessionID: "session-" + actor, SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := state.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization_sessions.sessions SET record=record || jsonb_build_object('Schema',2,'CSRF',$1::jsonb) WHERE tenant_id=$2 AND session_id=$3`, wire, string(x.scope.TenantID), "session-"+actor); err != nil {
		t.Fatal(err)
	}
	return x.admin, token, []session.CSRFKey{key}
}

func managedSCIMGroupParentProjectionState(t *testing.T, x managedDirectoryDeletionFixture) string {
	t.Helper()
	var state string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY resource_id) FROM scim.groups g),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.managed_connections c))::text`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}
