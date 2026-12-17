//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// One real Group-page batch supplies original receipts, retained ciphertext and
// the actual native settlement SQL. Only that original generation predecessor
// is restored inside test transactions. This proves the private two-write
// participant, not production page admission/custody wiring (owned separately).
func TestNativeDirectorySourcePassSettleAtomicCheckpointAndFrontier(t *testing.T) {
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	installRetainedMixedCustody(t, j)
	x, f := j.fixture, j.fixture.provider.f
	// advanceDirectorySourcePassSettledPage cannot succeed on the shipped
	// migration: frontier_migration.go:27 installs the frontier and the
	// selected-hold guard together, and the selected-hold guard refuses its
	// legacy settlement write once a frontier exists. This test proves only the
	// isolated two-write participant against the frontier trigger.
	// DEVELOP-7883 owns deleting or rewiring the participant.
	install, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := install.Exec(f.ctx, ssopg.DirectorySourcePassFrontierSQLForTest); err != nil {
		_ = install.Rollback(f.ctx)
		t.Fatal("install native frontier guard in the owned fixture", err)
	}
	if err := install.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	users := j.request
	users.Deltas = users.Deltas[:2]
	admitted, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ApplyGeneration(f.ctx, users)
	if err != nil || len(admitted.ChildOutcomes) != 2 {
		t.Fatal("admit genuine original Users before the selected Group page", err)
	}
	for i, child := range admitted.ChildOutcomes {
		if child.Outcome != identity.CommitOutcomeCommitted || child.Binding.CommandID != j.childIDs[i] || child.Validate() != nil {
			t.Fatal("User prerequisite was not the original committed receipt")
		}
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
	generation, err := x.sync.Status(f.ctx, j.generation.ID)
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
	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	userPage, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, original, budget)
	if err != nil || !userPage.Complete {
		t.Fatal("bounded fixture did not expose actual exhausted Users", err)
	}
	frontier := ssopg.DirectorySourcePassTraversalStateForTest{ConnectionVersion: bindings.ConnectionVersion, Epoch: userPage.Epoch.Revision, ValidUntil: bindings.ValidUntil, Phase: "users"}
	fixture := directorySourcePassFinishJourney{journey: j, generation: generation, scope: scope}
	persistDirectorySourcePassFinishFixtureFrontier(t, &fixture, nil, frontier)
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_valid_until FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(generation.ID)).Scan(&frontier.ValidUntil); err != nil {
		t.Fatal("retain the stored PostgreSQL cutoff projection", err)
	}
	groupsStart, err := ssopg.DirectorySourcePassUsersSuccessorForTest(f.ctx, j.config.Source, scope, fixture.generation, frontier, userPage)
	if err != nil {
		t.Fatal(err)
	}
	persistDirectorySourcePassFinishFixtureFrontier(t, &fixture, &frontier, groupsStart)
	defer clear(groupsStart.Terminal)
	page, successor, err := ssopg.DirectorySourcePassGroupsForTest(f.ctx, j.config.Source, scope, fixture.generation, groupsStart, budget)
	if err != nil || !page.Complete || successor.Phase != "inventory-exhausted" {
		t.Fatal("select real bounded terminal Group page", err)
	}
	selected := map[string]bool{}
	for _, group := range page.Groups {
		selected[group.ResourceID] = true
	}
	if !selected[j.groups[0]] || !selected[j.groups[1]] {
		t.Fatal("native page omitted a required mapped Group")
	}
	_, firstGroupSuccessor, err := ssopg.DirectorySourcePassGroupsForTest(f.ctx, j.config.Source, scope, fixture.generation, groupsStart,
		scim.SnapshotBudget{Resources: 1, Bytes: budget.Bytes})
	if err != nil || firstGroupSuccessor.Phase != "groups" || len(firstGroupSuccessor.Cursor) == 0 {
		t.Fatal("retain genuine alternative Group cursor for stale-predecessor case", err)
	}
	defer clear(firstGroupSuccessor.Cursor)
	beforeBatch := fixture.generation
	request := j.request
	request.PredecessorCheckpoint, request.Deltas = beforeBatch.Checkpoint, request.Deltas[2:]
	batch := j.batch
	batch.PredecessorCheckpoint, batch.Deltas = request.PredecessorCheckpoint, request.Deltas

	loss, fault := providerLossService(t, f, x.provider.config, "INSERT INTO organization.directory_team_grants")
	loss, err = loss.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := loss.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := admin.WithRetainedMixedChildren(j.config)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := worker.ApplyGeneration(f.ctx, request)
	if !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || partial.Checkpoint != ([32]byte{}) {
		t.Fatal("retain genuine unresolved original Group batch", err)
	}
	var commitment, retained []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(generation.ID)).Scan(&commitment, &retained); err != nil || len(commitment) != 32 || len(retained) == 0 {
		t.Fatal("actual original hold was not retained", err)
	}
	defer clear(retained)
	trace := new(providerTrace)
	provider, err := tracedProviderService(t, f, x.provider.config, trace).ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	admin, err = provider.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err = admin.WithRetainedMixedChildren(j.config)
	if err != nil {
		t.Fatal(err)
	}
	complete, err := worker.ResumePendingGeneration(f.ctx, generation.Provider)
	if err != nil || len(complete.ChildOutcomes) != len(request.Deltas) {
		t.Fatal("recover actual original Group batch", err)
	}
	for i, child := range complete.ChildOutcomes {
		if child.Outcome != identity.CommitOutcomeCommitted || child.Binding.CommandID != j.childIDs[i+2] || child.Validate() != nil {
			t.Fatal("page contains an uncommitted or foreign required child")
		}
		var encoded []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND state='committed'
 AND command_id=decode(translate($3,'-_','+/')||'==','base64')`, string(scope.TenantID), child.Binding.OperationID, string(child.Binding.CommandID)).Scan(&encoded); err != nil {
			t.Fatal("recover original receipt from native journal", err)
		}
		var original identity.CommandResult
		if json.Unmarshal(encoded, &original) != nil || !reflect.DeepEqual(child, original) {
			t.Fatal("result is not the native original committed receipt")
		}
	}
	settled, err := x.sync.Status(f.ctx, generation.ID)
	if err != nil || settled.Version != beforeBatch.Version+2 || settled.Checkpoint != complete.Checkpoint {
		t.Fatal("native hold/settlement did not establish exact successor", err)
	}
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	var nativeSettle providerQuery
	for _, query := range queries {
		// Native settlement uses raw pgx.Tx and its Go-argument query tracer;
		// explicit wire OIDs belong to Work's separate ExecParams path. Keep the
		// real traced native statement even without that Work-only metadata.
		if strings.HasPrefix(query.sql, "UPDATE sso_providers.directory_sync_generations") && strings.Contains(query.sql, "SET state=CASE state WHEN 'canceling'") &&
			(nativeSettle.sql == "" || len(query.oids) > len(nativeSettle.oids)) {
			nativeSettle = query
		}
	}
	if nativeSettle.sql == "" {
		t.Fatal("native original recovery did not execute its settlement SQL")
	}
	if len(nativeSettle.args) != 15 || nativeSettle.args[0] != string(settled.ID) {
		t.Fatal("captured settlement did not belong to the actual original generation")
	}
	capturedPredecessor, predecessorOK := nativeSettle.args[8].([]byte)
	capturedSuccessor, successorOK := nativeSettle.args[10].([]byte)
	if !predecessorOK || !successorOK || !bytes.Equal(capturedPredecessor, beforeBatch.Checkpoint[:]) || !bytes.Equal(capturedSuccessor, complete.Checkpoint[:]) {
		t.Fatal("captured native settlement did not adopt the proven original checkpoint successor")
	}
	unchanged := captureDirectoryMixedDriftState(t, j)
	for _, scenario := range []string{"unresolved original", "late version", "late cursor", "changed cutoff", "canceled", "commit"} {
		t.Run(scenario, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(f.ctx)
			state := "reconciling"
			if scenario == "canceled" {
				state = "canceling"
			}
			if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state=$2,pending_batch=$3,pending_original=$4,checkpoint=$5,version=$6::numeric,
 read_count=$7::numeric,applied_count=$8::numeric,rejected_count=$9::numeric WHERE generation_id=$1`,
				string(settled.ID), state, commitment, retained, beforeBatch.Checkpoint[:], strconv.FormatUint(beforeBatch.Version+1, 10),
				strconv.FormatUint(beforeBatch.ReadCount, 10), strconv.FormatUint(beforeBatch.AppliedCount, 10), strconv.FormatUint(beforeBatch.RejectedCount, 10)); err != nil {
				t.Fatal("restore only actual original pending predecessor inside transaction", err)
			}
			tag, err := tx.Exec(f.ctx, nativeSettle.sql, nativeSettle.args...)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("native first settlement write", err)
			}
			key, predecessor, result := settled, groupsStart, complete
			switch scenario {
			case "unresolved original":
				result = partial
			case "late version":
				key.Version--
			case "late cursor":
				predecessor = firstGroupSuccessor
			case "changed cutoff":
				predecessor.ValidUntil = predecessor.ValidUntil.Add(-time.Microsecond)
			}
			applied, err := ssopg.AdvanceDirectorySourcePassSettledPageForTest(f.ctx, tx, scope, key, batch, result, predecessor, successor)
			if scenario != "commit" {
				if err == nil || applied {
					t.Fatal("ineligible predecessor advanced its page", scenario)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				if captureDirectoryMixedDriftState(t, j) != unchanged {
					t.Fatal("failed second write escaped the transaction rollback")
				}
				return
			}
			if err != nil || !applied {
				t.Fatal("fully committed original batch could not atomically adopt its native successor", err)
			}
			if appliedAgain, err := ssopg.AdvanceDirectorySourcePassSettledPageForTest(f.ctx, tx, scope, key, batch, complete, groupsStart, successor); err != nil || appliedAgain {
				t.Fatal("exact installed successor was duplicated or refused", err)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	replay, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Rollback(f.ctx)
	if appliedAgain, err := ssopg.AdvanceDirectorySourcePassSettledPageForTest(f.ctx, replay, scope, settled, batch, complete, groupsStart, successor); err != nil || appliedAgain {
		t.Fatal("fresh transaction did not recognize the exact committed page successor", err)
	}
	if err := replay.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	final, err := x.sync.Status(f.ctx, settled.ID)
	if err != nil || final.Version != settled.Version+1 || final.Checkpoint != complete.Checkpoint || final.ReadCount != settled.ReadCount ||
		final.AppliedCount != settled.AppliedCount || final.RejectedCount != 0 || final.State != ssopg.DirectorySyncRunning {
		t.Fatal("atomic pair duplicated native settlement or finished the generation", err)
	}
	var phase, epoch, connection string
	var cutoff time.Time
	var cursor, terminal []byte
	var noPending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_phase,source_pass_epoch::text,source_pass_connection_version::text,
 source_pass_valid_until,source_pass_cursor,source_pass_terminal,pending_original IS NULL AND pending_batch IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(settled.ID)).Scan(&phase, &epoch, &connection, &cutoff, &cursor, &terminal, &noPending); err != nil ||
		phase != successor.Phase || epoch != strconv.FormatUint(groupsStart.Epoch, 10) || connection != strconv.FormatUint(groupsStart.ConnectionVersion, 10) ||
		!cutoff.Equal(groupsStart.ValidUntil) || !bytes.Equal(cursor, successor.Cursor) || !bytes.Equal(terminal, groupsStart.Terminal) || !noPending {
		t.Fatal("atomic page settlement changed original custody or retained pending input", err)
	}
	var nativeEpoch string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT inventory_epoch::text FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
		string(scope.TenantID), string(scope.OrganizationID), scope.ProviderID, scope.ConnectionID).Scan(&nativeEpoch); err != nil || nativeEpoch != epoch {
		t.Fatal("native child changed the selected SCIM inventory epoch", err)
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
}
