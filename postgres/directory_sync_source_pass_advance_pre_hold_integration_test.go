//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySourcePassAdvanceRecoversOriginalSelectionBeforeFirstHold(t *testing.T) {
	x := newDirectorySourcePassAdvanceJourney(t)
	j, f := x.journey, x.journey.fixture.provider.f
	request := directorySourcePassAdvanceRequest(x)
	users, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("retain the genuine terminal before selecting Groups", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, users, request.GenerationID, request.ExpectedVersion)
	request.ExpectedVersion = users.Completion.Feature.AfterVersion
	request.UserBudget.Resources = 2
	before, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	if err != nil {
		t.Fatal(err)
	}
	frontier := directorySourcePassAdvanceFrontier(t, j, before)
	var noPrepared bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(request.GenerationID)).Scan(&noPrepared); err != nil || !noPrepared {
		t.Fatal("pre-hold cut already retained prepared selection custody", err)
	}
	unchanged := directorySourcePassPreHoldEffects(t, j)

	// ReserveCommand freezes command_plan in its reservation transaction before
	// returning the handle needed by Begin. Losing that COMMIT response stops
	// the first child before ApplyFeature can acquire the generation's hold.
	loss, fault := providerLossService(t, f, j.fixture.provider.config, "UPDATE identity.commands SET command_plan=")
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
	if !fault.seen.Load() || !fault.lost.Load() || err == nil || partial.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("first child reservation loss did not leave an unresolved Advance", err)
	}
	var childID, originalPlan []byte
	var pendingCount int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND state='pending' AND command_plan IS NOT NULL`,
		string(j.scope.TenantID), sso.DirectoryTeamMembershipOperation().OperationID).Scan(&pendingCount); err != nil || pendingCount != 1 {
		t.Fatal("pre-hold interruption did not retain exactly one genuine reserved child", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id,command_plan FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND state='pending' AND command_plan IS NOT NULL`,
		string(j.scope.TenantID), sso.DirectoryTeamMembershipOperation().OperationID).Scan(&childID, &originalPlan); err != nil || len(childID) != 16 || len(originalPlan) == 0 {
		t.Fatal("pre-hold child lost its native original identity or frozen plan", err)
	}
	defer clear(originalPlan)
	after, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	var noHold bool
	holdErr := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(request.GenerationID)).Scan(&noHold)
	if err != nil || holdErr != nil || after != before || !noHold || directorySourcePassPreHoldEffects(t, j) != unchanged {
		t.Fatal("reservation-only interruption changed the checkpoint, frontier, counters or durable effects", err, holdErr)
	}
	var preparedMarker, preparedOriginal []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_prepared_marker,source_pass_prepared_original
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(request.GenerationID)).Scan(&preparedMarker, &preparedOriginal); err != nil {
		t.Fatal("read the retained pre-hold selection custody", err)
	}
	defer clear(preparedMarker)
	defer clear(preparedOriginal)
	if len(preparedMarker) != 32 || bytes.Equal(preparedMarker, make([]byte, 32)) || len(preparedOriginal) == 0 || len(preparedOriginal) > 1116205 {
		t.Fatal("reservation-only interruption did not retain the bounded nonzero marker and exact selected original")
	}

	// Match the existing native pending-lease fixtures: expire only this real
	// reservation, never install or replace its plan, custody, or fingerprint.
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 microsecond'
 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND state='pending' AND command_plan=$4`,
		childID, string(j.scope.TenantID), sso.DirectoryTeamMembershipOperation().OperationID, originalPlan)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("exact native reserved child lease was unavailable", err)
	}
	// The failed worker is discarded. This separately constructed native owner
	// receives only the same public request, not the selected page or ciphertext.
	beforeRestart := captureDirectorySourcePassAdvanceProgress(t, j)
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		logDirectorySourcePassAdvanceProgress(t, j, beforeRestart)
		t.Fatal("restart did not recover the original selection reserved before its first hold", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, result, request.GenerationID, before.Version+1)
	settled, err := j.fixture.sync.Status(f.ctx, request.GenerationID)
	if err != nil || settled.State != ssopg.DirectorySyncRunning || settled.Version != before.Version+2 ||
		settled.Checkpoint == before.Checkpoint || settled.ReadCount != before.ReadCount+2 ||
		settled.AppliedCount != before.AppliedCount+2 || settled.RejectedCount != before.RejectedCount {
		t.Fatal("restart did not settle exactly the original two selected children", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(request.GenerationID)).Scan(&noPrepared); err != nil || !noPrepared {
		t.Fatal("settlement retained stale prepared selection custody", err)
	}
	var recoveredPlan []byte
	var childState string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,command_plan FROM identity.commands
 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, childID, string(j.scope.TenantID),
		sso.DirectoryTeamMembershipOperation().OperationID).Scan(&childState, &recoveredPlan); err != nil || childState != "committed" || !bytes.Equal(recoveredPlan, originalPlan) {
		t.Fatal("restart replaced the reserved original child or its cipher-derived frozen plan", err)
	}
	clear(recoveredPlan)
	assertDirectorySourcePassAdvanceChildReceipts(t, j, 2)
	var grants, roles, audits, ordinaryEvents, roleEvents int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.directory_team_grants WHERE active),
 (SELECT count(*) FROM organization.directory_team_role_grants),
 (SELECT count(*) FROM audit.records WHERE action=$1 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1')`,
		sso.DirectoryTeamMembershipOperation().OperationID).Scan(&grants, &roles, &audits, &ordinaryEvents, &roleEvents)
	if err != nil || grants != 2 || roles != 1 || audits != 2 || ordinaryEvents != 1 || roleEvents != 1 {
		t.Fatal("pre-hold recovery duplicated or omitted the original protected child effects", err)
	}
	next := directorySourcePassAdvanceFrontier(t, j, settled)
	if next.Phase != "inventory-exhausted" || next.ConnectionVersion != frontier.ConnectionVersion ||
		next.Epoch != frontier.Epoch || !next.ValidUntil.Equal(frontier.ValidUntil) {
		t.Fatal("restart selected another logical page or renewed the original deadline")
	}
	stable := captureDirectoryMixedDriftState(t, j)
	replay, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("completed retry did not recover the exact pre-hold original Advance", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, stable)
}

func directorySourcePassPreHoldEffects(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	var state map[string]json.RawMessage
	if err := json.Unmarshal([]byte(captureDirectoryMixedDriftState(t, j)), &state); err != nil {
		t.Fatal(err)
	}
	// Prepared custody is asserted separately at this cut. Keep every other
	// generation field, audit, lifecycle and domain effect in the comparison.
	var generation map[string]json.RawMessage
	if err := json.Unmarshal(state["generation"], &generation); err != nil || generation == nil {
		t.Fatal("decode the exact generation evidence", err)
	}
	delete(generation, "source_pass_prepared_marker")
	delete(generation, "source_pass_prepared_original")
	encodedGeneration, err := json.Marshal(generation)
	if err != nil {
		t.Fatal(err)
	}
	state["generation"] = encodedGeneration
	// The native reservation and claim are the only other permitted changes.
	delete(state, "commands")
	delete(state, "claims")
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
