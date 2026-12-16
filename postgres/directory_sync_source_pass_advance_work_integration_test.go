//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const directorySourcePassAdvanceAction = "identity.sso.directory-sync.advance-source-pass"

// Only the already-settled User prefix and initial frontier are fixture setup.
// The terminal User transition and subsequent Group selection use the public
// operation, not the finish fixture's raw frontier installation helper.
func TestNativeDirectorySourcePassAdvanceEmptyUserTerminalThenRealGroups(t *testing.T) {
	x := newDirectorySourcePassAdvanceJourney(t)
	j, f := x.journey, x.journey.fixture.provider.f
	before := captureDirectorySourcePassFinishOwnedState(t, j)
	children := directorySourcePassAdvanceChildren(t, j)
	request := directorySourcePassAdvanceRequest(x)
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("advance the actual empty native User terminal", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, result, x.generation.ID, x.generation.Version)
	want := x.generation
	want.Version++
	usersGeneration, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	if err != nil || usersGeneration != want || captureDirectorySourcePassFinishOwnedState(t, j) != before || directorySourcePassAdvanceChildren(t, j) != children {
		t.Fatal("empty User page invented a child, checkpoint, count or lifecycle-state change")
	}
	stored := directorySourcePassAdvanceFrontier(t, j, usersGeneration)
	if stored.Phase != "groups-start" || len(stored.Cursor) != 0 || len(stored.Terminal) == 0 ||
		stored.ConnectionVersion != x.frontier.ConnectionVersion || stored.Epoch != x.frontier.Epoch || !stored.ValidUntil.Equal(x.frontier.ValidUntil) {
		t.Fatal("empty terminal did not retain the exact original Groups-start custody")
	}
	settled := captureDirectoryMixedDriftState(t, j)
	replay, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("restart retry selected a later page instead of recovering the original Advance", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, settled)

	groupRequest := request
	groupRequest.ExpectedVersion = result.Completion.Feature.AfterVersion
	groupRequest.UserBudget.Resources = 2
	beforeGroups := captureDirectorySourcePassAdvanceProgress(t, j)
	groupResult, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, groupRequest)
	if err != nil {
		logDirectorySourcePassAdvanceProgress(t, j, beforeGroups)
		t.Fatal("settle the genuinely selected native Group page", err)
	}
	// An effectful page keeps the existing original hold increment. Its actual
	// settlement and frontier share the following single sequential Work write.
	assertDirectorySourcePassAdvanceReceipt(t, groupResult, request.GenerationID, usersGeneration.Version+1)
	groupGeneration, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	if err != nil || groupGeneration.Version != usersGeneration.Version+2 || groupGeneration.State != ssopg.DirectorySyncRunning ||
		groupGeneration.Checkpoint == usersGeneration.Checkpoint || groupGeneration.ReadCount != usersGeneration.ReadCount+2 ||
		groupGeneration.AppliedCount != usersGeneration.AppliedCount+2 || groupGeneration.RejectedCount != usersGeneration.RejectedCount {
		t.Fatal("effectful page did not settle exactly its two mapped original children")
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
	assertDirectorySourcePassAdvanceChildReceipts(t, j, 2)
	groupFrontier := directorySourcePassAdvanceFrontier(t, j, groupGeneration)
	if groupFrontier.Phase != "inventory-exhausted" || len(groupFrontier.Cursor) != 0 || len(groupFrontier.Terminal) == 0 ||
		groupFrontier.ConnectionVersion != stored.ConnectionVersion || groupFrontier.Epoch != stored.Epoch || !groupFrontier.ValidUntil.Equal(stored.ValidUntil) {
		t.Fatal("Group checkpoint did not commit with the exact selected frontier")
	}
	finalCustody, err := j.config.Source.PrepareDirectorySourcePassFinishCustody(f.ctx, groupFrontier.Terminal)
	if err != nil {
		t.Fatal("native source rejected genuine final terminal after the Organization effect", err)
	}
	fields, err := finalCustody.Fields()
	if err != nil {
		t.Fatal("read authenticated final terminal commitments", err)
	}
	expectedEpoch, err := scimpostgres.DirectorySourcePassEpochField(scimpostgres.DirectorySourceEpoch{Scope: x.scope,
		ConnectionVersion: stored.ConnectionVersion, Revision: stored.Epoch})
	if err != nil || len(fields) != 2 || fields[1].Name != expectedEpoch.Name || fields[1].Value.Kind != expectedEpoch.Value.Kind ||
		!bytes.Equal(fields[1].Value.Bytes, expectedEpoch.Value.Bytes) {
		t.Fatal("authorized terminal rewrap changed the exact original native source epoch", err)
	}
	settled = captureDirectoryMixedDriftState(t, j)
	replayedGroup, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, groupRequest)
	if err != nil || !reflect.DeepEqual(replayedGroup, groupResult) {
		t.Fatal("effectful restart retry replaced the original Advance receipt", err)
	}
	olderPage, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || !reflect.DeepEqual(olderPage, result) {
		t.Fatal("a later committed page replaced the first page's receipt", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, settled)
}

func TestNativeDirectorySourcePassAdvanceExpiredTerminalDoesNotProgress(t *testing.T) {
	x := newDirectorySourcePassAdvanceJourney(t)
	j, f := x.journey, x.journey.fixture.provider.f
	request := directorySourcePassAdvanceRequest(x)
	waitForDirectorySourcePassExpiry(t, f.ctx, x.frontier.ValidUntil)
	generation := captureDirectorySourcePassFinishNativeGeneration(t, j)
	frontier := captureDirectorySourcePassFinishStoredFrontier(t, j)
	owned := captureDirectorySourcePassFinishOwnedState(t, j)
	children := directorySourcePassAdvanceChildren(t, j)
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if !errors.Is(err, sso.ErrForbidden) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("genuinely expired original source custody admitted page progress", err)
	}
	if captureDirectorySourcePassFinishNativeGeneration(t, j) != generation || captureDirectorySourcePassFinishStoredFrontier(t, j) != frontier ||
		captureDirectorySourcePassFinishOwnedState(t, j) != owned || directorySourcePassAdvanceChildren(t, j) != children {
		t.Fatal("expired page changed native progress or child-owned effects")
	}
}

func TestNativeDirectorySourcePassAdvanceRetainsOriginalPendingBatchAndRollsBackFrontierFailure(t *testing.T) {
	x := newDirectorySourcePassAdvanceJourney(t)
	j, f := x.journey, x.journey.fixture.provider.f
	request := directorySourcePassAdvanceRequest(x)
	users, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("retain the genuine terminal before selecting Groups", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, users, request.GenerationID, request.ExpectedVersion)
	usersGeneration, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	if err != nil || usersGeneration.Version != users.Completion.Feature.AfterVersion {
		t.Fatal("read the native generation after the terminal User page", err)
	}
	request.ExpectedVersion = users.Completion.Feature.AfterVersion
	request.UserBudget.Resources = 2
	frontier := captureDirectorySourcePassFinishStoredFrontier(t, j)
	loss, fault := providerLossService(t, f, j.fixture.provider.config, "INSERT INTO organization.directory_team_grants")
	loss, err = loss.ForOrganization(string(j.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := loss.DirectorySync(j.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := admin.WithRetainedMixedChildren(j.config)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := worker.AdvanceSourcePassPage(f.ctx, request)
	if !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || partial.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("actual original Group commit loss did not retain an unresolved page", err)
	}
	held, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil || held.State != ssopg.DirectorySyncReconciling || held.Version != usersGeneration.Version+1 ||
		held.Checkpoint != usersGeneration.Checkpoint || held.ReadCount != usersGeneration.ReadCount ||
		held.AppliedCount != usersGeneration.AppliedCount || captureDirectorySourcePassFinishStoredFrontier(t, j) != frontier {
		t.Fatal("unknown child advanced the original checkpoint, counts or frontier", err)
	}
	var pendingBatch, pendingOriginal []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(j.generation.ID)).Scan(&pendingBatch, &pendingOriginal); err != nil || len(pendingBatch) != 32 || len(pendingOriginal) == 0 {
		t.Fatal("effectful selection did not retain its authentic original pending custody", err)
	}
	defer clear(pendingOriginal)
	// A fixture-only storage failure at the frontier write distinguishes one
	// atomic selected settlement from committing the legacy checkpoint first.
	_, err = f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION sso_providers.reject_selected_page_frontier() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture selected frontier failure'; END $$;
 CREATE TRIGGER reject_selected_page_frontier BEFORE UPDATE ON sso_providers.directory_sync_generations
 FOR EACH ROW WHEN (OLD.source_pass_phase='groups-start' AND NEW.source_pass_phase='inventory-exhausted')
 EXECUTE FUNCTION sso_providers.reject_selected_page_frontier()`)
	if err != nil {
		t.Fatal("install bounded native settlement rollback fixture", err)
	}
	beforeRetry := captureDirectorySourcePassAdvanceProgress(t, j)
	failed, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	t.Logf("frontier-fixture retry classification: error_type=%T error_present=%t conflict=%t forbidden=%t reconciliation=%t",
		err, err != nil, errors.Is(err, sso.ErrConflict), errors.Is(err, sso.ErrForbidden), errors.Is(err, sso.ErrDirectoryReconciliation))
	logDirectorySourcePassAdvanceProgress(t, j, beforeRetry)
	if err == nil || failed.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("frontier failure was acknowledged as committed progress")
	}
	after, statusErr := j.fixture.sync.Status(f.ctx, j.generation.ID)
	var retainedBatch, retainedOriginal []byte
	pendingErr := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(j.generation.ID)).Scan(&retainedBatch, &retainedOriginal)
	defer clear(retainedOriginal)
	if statusErr != nil || pendingErr != nil || after != held || !bytes.Equal(retainedBatch, pendingBatch) ||
		!bytes.Equal(retainedOriginal, pendingOriginal) || captureDirectorySourcePassFinishStoredFrontier(t, j) != frontier {
		t.Fatal("failed selected Work committed a checkpoint prefix or replaced original pending custody", statusErr, pendingErr)
	}
	assertDirectorySourcePassAdvanceChildReceipts(t, j, 2)
	originalChildren := directorySourcePassAdvanceChildren(t, j)
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER reject_selected_page_frontier ON sso_providers.directory_sync_generations;
 DROP FUNCTION sso_providers.reject_selected_page_frontier()`); err != nil {
		t.Fatal(err)
	}
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("restart did not settle the same original pending page", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, result, request.GenerationID, held.Version)
	settledGeneration, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	if err != nil || settledGeneration.Checkpoint == held.Checkpoint || settledGeneration.ReadCount != held.ReadCount+2 ||
		settledGeneration.AppliedCount != held.AppliedCount+2 || settledGeneration.State != ssopg.DirectorySyncRunning ||
		directorySourcePassAdvanceChildren(t, j) != originalChildren {
		t.Fatal("restart reconstructed children or lost the original selected page settlement")
	}
	if got := directorySourcePassAdvanceFrontier(t, j, settledGeneration); got.Phase != "inventory-exhausted" {
		t.Fatal("original checkpoint did not settle with its selected frontier")
	}
	settled := captureDirectoryMixedDriftState(t, j)
	replay, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("completed retry did not recover the exact original Advance record", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, settled)
}

func directorySourcePassAdvanceRequest(x directorySourcePassFinishJourney) ssopg.DirectorySourcePassAdvanceRequest {
	return ssopg.DirectorySourcePassAdvanceRequest{GenerationID: x.generation.ID, ProviderID: x.generation.Provider,
		ExpectedVersion: x.generation.Version, UserBudget: scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20},
		GroupBudget: scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}, MaximumEdges: 50}
}

func newDirectorySourcePassAdvanceJourney(t *testing.T) directorySourcePassFinishJourney {
	t.Helper()
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil || len(history) == 0 {
		t.Fatal("load native source epoch migration", err)
	}
	j := newDirectoryMixedJourney(t, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 692},
		migrationList(history[len(history)-1:]))
	installRetainedMixedCustody(t, j)
	installDirectorySourcePassFinishFixtureSchema(t, j)
	prior := j.config.Authorization
	policy := directorySourcePassAdvancePolicy{prior: prior, tenant: j.scope.TenantID, generation: j.generation.ID}
	j.config.Authorization = policy
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
	f := j.fixture.provider.f
	users := j.request
	users.Deltas = users.Deltas[:2]
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ApplyGeneration(f.ctx, users)
	if err != nil || len(result.ChildOutcomes) != 2 {
		t.Fatal("settle only the real User prerequisite children", err)
	}
	for i, child := range result.ChildOutcomes {
		if child.Outcome != identity.CommitOutcomeCommitted || child.Binding.CommandID != j.childIDs[i] || child.Validate() != nil {
			t.Fatal("User fixture did not retain its genuine original committed receipts")
		}
	}
	j.assertNoSuffix(t)
	// The base fixture's unrelated Group references a third User. Retire only
	// that Group through native CRUD before observing the original pass epoch;
	// directorySourcePassGroupUserIDs deliberately skips its tombstone.
	baseline, err := j.fixture.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet,
		Credential: j.fixture.bearer, ResourceID: j.fixture.groupID})
	if err != nil || baseline.Status != 200 || baseline.ETag == "" {
		t.Fatal("read the inherited baseline Group with its actual deletion precondition", err)
	}
	deleted, err := j.fixture.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupDelete,
		Credential: j.fixture.bearer, ResourceID: j.fixture.groupID, IfMatch: baseline.ETag})
	if err != nil || deleted.Status != 204 {
		t.Fatal("retire only the inherited unrelated Group through native CRUD", err)
	}
	generation, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	x := directorySourcePassFinishJourney{journey: j, generation: generation, scope: scim.Scope{TenantID: j.scope.TenantID,
		OrganizationID: j.scope.OrganizationID, ProviderID: string(generation.Provider), ConnectionID: j.scope.ConnectionID}}
	x.original, err = j.config.Source.ObserveDirectorySource(f.ctx, x.scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := x.original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	groups, err := j.config.Source.ReadDirectoryGroupInventoryPage(f.ctx, x.original, scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20})
	if err != nil || !groups.Complete {
		t.Fatal("read the actual complete native Group inventory before the bounded pass", err)
	}
	activeGroups, edges := 0, 0
	targets := make(map[string]bool)
	for _, group := range groups.Groups {
		if group.Deleted {
			continue
		}
		if group.ResourceID != j.groups[0] && group.ResourceID != j.groups[1] {
			t.Fatal("fixture retained an active Group outside the two intended mappings")
		}
		activeGroups++
		for _, member := range group.Members {
			if member.Type != "User" || (member.ResourceID != j.users[0] && member.ResourceID != j.users[1]) {
				t.Fatal("fixture Group targets an unrelated or non-User resource")
			}
			edges++
			targets[member.ResourceID] = true
		}
	}
	if activeGroups != 2 || edges != 2 || len(targets) != 2 {
		t.Fatal("fixture must retain exactly two nondeleted Group effects and two targeted Users")
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	page, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, x.original, budget)
	if err != nil {
		t.Fatal(err)
	}
	x.frontier = ssopg.DirectorySourcePassTraversalStateForTest{ConnectionVersion: bindings.ConnectionVersion, Epoch: page.Epoch.Revision,
		ValidUntil: bindings.ValidUntil, Phase: "users"}
	persistDirectorySourcePassFinishFixtureFrontier(t, &x, nil, x.frontier)
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_valid_until FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(generation.ID)).Scan(&x.frontier.ValidUntil); err != nil {
		t.Fatal(err)
	}
	for pages := 0; pages < 8; pages++ {
		if page.Complete {
			if len(page.Users) != 0 || len(x.frontier.Cursor) == 0 {
				t.Fatal("fixture did not stop before a genuinely empty terminal User continuation")
			}
			return x
		}
		next, err := ssopg.DirectorySourcePassUsersSuccessorForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, page)
		if err != nil {
			t.Fatal(err)
		}
		persistDirectorySourcePassFinishFixtureFrontier(t, &x, &x.frontier, next)
		x.frontier = next
		page, err = ssopg.DirectorySourcePassContinueUsersForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, budget)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("bounded native User fixture did not reach its empty terminal")
	return x
}

type directorySourcePassAdvancePolicy struct {
	prior      authorization.Service
	tenant     identity.TenantID
	generation identity.CommandID
}

func (p directorySourcePassAdvancePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if d.Request.Action != directorySourcePassAdvanceAction {
		return p.prior.Decide(ctx, d)
	}
	outcome := authorization.Deny
	if d.Request.Tenant == authorization.TenantID(p.tenant) && d.Request.Subject.Kind == authorization.SubjectServiceAccount &&
		d.Request.Subject.ID == directoryTestActor && d.Request.Resource.Type == "sso.directory-sync-generation" &&
		d.Request.Resource.ID == authorization.ResourceID(p.generation) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

func assertDirectorySourcePassAdvanceReceipt(t *testing.T, result ssopg.DirectorySourcePassAdvanceResult, generation identity.CommandID, before uint64) {
	t.Helper()
	r := result.Completion
	if r.Outcome != identity.CommitOutcomeCommitted || r.Validate() != nil || r.Feature == nil || r.Feature.BeforeVersion != before ||
		r.Feature.AfterVersion != before+1 || r.Binding.RecordID != string(generation) ||
		r.Binding.OperationID != directorySourcePassAdvanceAction || r.Binding.SchemaID != "sso-directory-sync-source-pass-advance-v1" ||
		r.Binding.SchemaVersion != 1 || r.Binding.ActorKind != authorization.SubjectServiceAccount ||
		r.Binding.ActorID != directoryTestActor || r.Binding.UserID != "" || r.Binding.CommandID == generation {
		t.Fatal("Advance did not commit one actual record-bound sequential Work transition")
	}
}

func directorySourcePassAdvanceFrontier(t *testing.T, j directoryMixedJourney, generation ssopg.DirectorySyncGeneration) ssopg.DirectorySourcePassTraversalStateForTest {
	t.Helper()
	f := j.fixture.provider.f
	var frontier ssopg.DirectorySourcePassTraversalStateForTest
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_connection_version::bigint,source_pass_epoch::bigint,
 source_pass_valid_until,source_pass_phase,source_pass_cursor,source_pass_terminal
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1 AND pending_original IS NULL AND pending_batch IS NULL`,
		string(generation.ID)).Scan(&frontier.ConnectionVersion, &frontier.Epoch, &frontier.ValidUntil, &frontier.Phase, &frontier.Cursor, &frontier.Terminal); err != nil {
		t.Fatal("read atomically settled native page frontier", err)
	}
	return frontier
}

func directorySourcePassAdvanceChildren(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	f := j.fixture.provider.f
	var records string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(jsonb_build_array(command_id,purpose,state,result) ORDER BY command_id)::text,'[]')
 FROM identity.commands WHERE tenant_id=$1 AND purpose IN ($2,$3,$4)`, string(j.scope.TenantID),
		sso.DirectoryUserAdmissionOperation().OperationID, sso.DirectoryUserDeprovisionOperation().OperationID,
		sso.DirectoryTeamMembershipOperation().OperationID).Scan(&records); err != nil {
		t.Fatal("capture exact original native child journal", err)
	}
	return records
}

type directorySourcePassAdvanceProgress struct {
	prepared, held         bool
	committedGroupChildren int
	frontier               string
}

func captureDirectorySourcePassAdvanceProgress(t *testing.T, j directoryMixedJourney) directorySourcePassAdvanceProgress {
	t.Helper()
	var generation map[string]json.RawMessage
	if err := json.Unmarshal([]byte(captureDirectorySourcePassFinishNativeGeneration(t, j)), &generation); err != nil {
		t.Fatal("decode generation for aggregate progress diagnostic", err)
	}
	present := func(field string) bool {
		value := generation[field]
		return len(value) != 0 && !bytes.Equal(value, []byte("null"))
	}
	progress := directorySourcePassAdvanceProgress{
		prepared: present("source_pass_prepared_marker") || present("source_pass_prepared_original"),
		held:     present("pending_batch") || present("pending_original") || present("source_pass_pending_page"),
		frontier: captureDirectorySourcePassFinishStoredFrontier(t, j),
	}
	var children [][4]json.RawMessage
	if err := json.Unmarshal([]byte(directorySourcePassAdvanceChildren(t, j)), &children); err != nil {
		t.Fatal("decode child journal for aggregate progress diagnostic", err)
	}
	for _, child := range children {
		var purpose, state string
		if err := json.Unmarshal(child[1], &purpose); err != nil {
			t.Fatal("decode child purpose for aggregate progress diagnostic", err)
		}
		if err := json.Unmarshal(child[2], &state); err != nil {
			t.Fatal("decode child state for aggregate progress diagnostic", err)
		}
		if purpose == sso.DirectoryTeamMembershipOperation().OperationID && state == "committed" {
			progress.committedGroupChildren++
		}
	}
	return progress
}

func logDirectorySourcePassAdvanceProgress(t *testing.T, j directoryMixedJourney, before directorySourcePassAdvanceProgress) {
	t.Helper()
	after := captureDirectorySourcePassAdvanceProgress(t, j)
	t.Logf("Group Advance progress: prepared_before=%t prepared_after=%t held_before=%t held_after=%t committed_membership_role_children_before=%d committed_membership_role_children_after=%d frontier_changed=%t",
		before.prepared, after.prepared, before.held, after.held,
		before.committedGroupChildren, after.committedGroupChildren, before.frontier != after.frontier)
}

func assertDirectorySourcePassAdvanceChildReceipts(t *testing.T, j directoryMixedJourney, count int) {
	t.Helper()
	f := j.fixture.provider.f
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT result FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND state='committed' ORDER BY command_id`,
		string(j.scope.TenantID), sso.DirectoryTeamMembershipOperation().OperationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			t.Fatal(err)
		}
		var original identity.CommandResult
		if json.Unmarshal(encoded, &original) != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted ||
			original.Binding.TenantID != j.scope.TenantID || original.Binding.ActorID != directoryTestActor {
			t.Fatal("selected page did not retain a valid native original child receipt")
		}
		seen++
	}
	if rows.Err() != nil || seen != count {
		t.Fatal("selected page invented, dropped or repeated original child commands", seen, rows.Err())
	}
}
