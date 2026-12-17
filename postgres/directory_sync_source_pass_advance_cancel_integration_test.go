//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// Storage-only proof: real original receipts and sealed selected original, no
// public Advance, cancellation-authority or new-child-effect claim.
func TestNativeDirectorySourcePassCanceledStopClearsOnlyExactSelectedOriginal(t *testing.T) {
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	installRetainedMixedCustody(t, j)
	f := j.fixture.provider.f
	scope := scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID,
		ProviderID: string(j.generation.Provider), ConnectionID: j.scope.ConnectionID}
	observation, err := j.config.Source.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := observation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	page, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, observation, scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ApplyGeneration(f.ctx, j.request)
	if err != nil {
		t.Fatal(err)
	}
	g, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassCanceledMigrationSQLForTest); err != nil {
		t.Fatal(err)
	}
	held := j.generation
	held.State, held.Version = ssopg.DirectorySyncReconciling, g.Version+3
	marker, ciphertext, _ := ssopg.DirectorySourcePassSelectedGuardFixtureForTest(t, held, j.batch, bindings, page.Epoch.Revision, j.config.AuthorityNamespace, result)
	defer clear(ciphertext)
	// Restore the original predecessor's progress before the frontier exists:
	// once a source pass starts, the guard refuses progress without custody.
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET checkpoint=$2,
 read_count=$3::numeric,applied_count=$4::numeric,rejected_count=$5::numeric WHERE generation_id=$1`, string(g.ID), held.Checkpoint[:],
		strconv.FormatUint(held.ReadCount, 10), strconv.FormatUint(held.AppliedCount, 10), strconv.FormatUint(held.RejectedCount, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1,
 source_pass_connection_version=$2::numeric,source_pass_epoch=$3::numeric,source_pass_valid_until=$4,source_pass_phase='users'
 WHERE generation_id=$1`, string(g.ID), strconv.FormatUint(bindings.ConnectionVersion, 10), strconv.FormatUint(page.Epoch.Revision, 10), bindings.ValidUntil); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1,
 source_pass_phase='groups-start',source_pass_terminal=$2 WHERE generation_id=$1`, string(g.ID), []byte("trigger-only predecessor terminal")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, "SAVEPOINT unselected_cancel_control"); err != nil {
		t.Fatal(err)
	}
	// Ordinary pending bytes cannot reach selected cancellation: the guard
	// refuses to hold them on a source-pass generation without page custody.
	_, err = tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='reconciling',version=$2::numeric,pending_batch=$3,pending_original=$4 WHERE generation_id=$1`, string(g.ID), strconv.FormatUint(held.Version, 10), marker, ciphertext)
	if refused, ok := errors.AsType[*pgconn.PgError](err); !ok || refused.Code != "23514" || refused.Message != "directory source pass requires selected page custody" {
		t.Fatal("ordinary pending bytes were held without selected page custody", err)
	}
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT unselected_cancel_control"); err != nil {
		t.Fatal(err)
	}
	// Pin the canceled CAS predicate on its own: with the guard disabled inside
	// this savepoint, an unselected pending hold still must not close.
	if _, err := tx.Exec(f.ctx, `ALTER TABLE sso_providers.directory_sync_generations DISABLE TRIGGER sso_directory_source_pass_frontier_guard`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='reconciling',version=$2::numeric,pending_batch=$3,pending_original=$4 WHERE generation_id=$1`, string(g.ID), strconv.FormatUint(held.Version, 10), marker, ciphertext); err != nil {
		t.Fatal("stage unselected pending hold with the guard disabled", err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='canceling',version=version+1 WHERE generation_id=$1`, string(g.ID)); err != nil {
		t.Fatal(err)
	}
	unselected := held
	unselected.State, unselected.Version = ssopg.DirectorySyncCanceling, held.Version+1
	unselectedQuery, unselectedArgs := ssopg.DirectorySourcePassCanceledStatementForTest(t, unselected, j.batch, bindings, page.Epoch.Revision, marker, ciphertext, nil)
	if tag, err := tx.Exec(f.ctx, unselectedQuery, unselectedArgs...); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("ordinary pending bytes acquired selected cancellation authority", err)
	}
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT unselected_cancel_control"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, "RELEASE SAVEPOINT unselected_cancel_control"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='reconciling',version=$2::numeric,
 pending_batch=$3,source_pass_pending_page=$3,pending_original=$4 WHERE generation_id=$1`, string(g.ID), strconv.FormatUint(held.Version, 10), marker, ciphertext); err != nil {
		t.Fatal("admit exact selected original", err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='canceling',version=version+1 WHERE generation_id=$1`, string(g.ID)); err != nil {
		t.Fatal(err)
	}
	held.State, held.Version = ssopg.DirectorySyncCanceling, held.Version+1
	var pending, selected, retained []byte
	frontierQuery := `SELECT jsonb_build_array(source_pass_connection_version,source_pass_epoch,source_pass_valid_until,
 source_pass_phase,source_pass_cursor,source_pass_terminal)::text FROM sso_providers.directory_sync_generations WHERE generation_id=$1`
	var frontierBefore, frontierAfter string
	if err := tx.QueryRow(f.ctx, frontierQuery, string(held.ID)).Scan(&frontierBefore); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT pending_batch,source_pass_pending_page,pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(g.ID)).Scan(&pending, &selected, &retained); err != nil || !bytes.Equal(pending, marker) || !bytes.Equal(selected, marker) || !bytes.Equal(retained, ciphertext) {
		t.Fatal("cancel request replaced selected original", err)
	}
	query, args := ssopg.DirectorySourcePassCanceledStatementForTest(t, held, j.batch, bindings, page.Epoch.Revision, marker, ciphertext, nil)
	for _, index := range []int{0, 9, 10, 11, 19, 20, 23, 24} {
		foreign := append([]any(nil), args...)
		switch index {
		case 0:
			foreign[index] = "different-generation"
		case 9:
			foreign[index] = strconv.FormatUint(held.Version+1, 10)
		case 19:
			foreign[index] = strconv.FormatUint(bindings.ConnectionVersion+1, 10)
		case 20:
			foreign[index] = strconv.FormatUint(page.Epoch.Revision+1, 10)
		default:
			foreign[index] = []byte("different original bytes")
		}
		tag, err := tx.Exec(f.ctx, query, foreign...)
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatal("substituted selected predecessor obtained canceled close", index, err)
		}
	}
	if _, err := tx.Exec(f.ctx, "SAVEPOINT selected_cancel_complete"); err != nil {
		t.Fatal(err)
	}
	completedQuery, completedArgs := ssopg.DirectorySourcePassCanceledStatementForTest(t, held, j.batch, bindings, page.Epoch.Revision, marker, ciphertext, &result)
	tag, err := tx.Exec(f.ctx, completedQuery, completedArgs...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("complete authoritative terminal outcomes could not close canceled original", err)
	}
	wantCheckpoint, err := result.NextCheckpoint(j.batch)
	if err != nil {
		t.Fatal(err)
	}
	var completedCheckpoint []byte
	var completedRead, completedApplied, completedRejected string
	if err := tx.QueryRow(f.ctx, `SELECT checkpoint,read_count::text,applied_count::text,rejected_count::text FROM sso_providers.directory_sync_generations WHERE generation_id=$1 AND state='canceled'`, string(held.ID)).Scan(&completedCheckpoint, &completedRead, &completedApplied, &completedRejected); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(completedCheckpoint, wantCheckpoint[:]) || completedRead != strconv.FormatUint(held.ReadCount+uint64(len(result.ChildOutcomes)), 10) || completedApplied != strconv.FormatUint(held.AppliedCount+uint64(len(result.ChildOutcomes)), 10) || completedRejected != strconv.FormatUint(held.RejectedCount, 10) {
		t.Fatal("canceled completion did not derive exact terminal checkpoint and counts")
	}
	if err := tx.QueryRow(f.ctx, frontierQuery, string(held.ID)).Scan(&frontierAfter); err != nil || frontierBefore != frontierAfter {
		t.Fatal("terminal canceled close advanced frontier or installed rewrap", err)
	}
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT selected_cancel_complete"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, "RELEASE SAVEPOINT selected_cancel_complete"); err != nil {
		t.Fatal(err)
	}
	tag, err = tx.Exec(f.ctx, query, args...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("exact canceled close must atomically clear both pending carriers and selected marker", err)
	}
	var checkpoint, cursor, terminal []byte
	var version, read, applied, rejected string
	if err := tx.QueryRow(f.ctx, `SELECT checkpoint,version::text,read_count::text,applied_count::text,rejected_count::text,
 pending_batch,source_pass_pending_page,pending_original,source_pass_cursor,source_pass_terminal
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1 AND state='canceled'`, string(held.ID)).Scan(&checkpoint, &version, &read, &applied, &rejected, &pending, &selected, &retained, &cursor, &terminal); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(checkpoint, held.Checkpoint[:]) || version != strconv.FormatUint(held.Version+1, 10) || read != strconv.FormatUint(held.ReadCount, 10) || applied != strconv.FormatUint(held.AppliedCount, 10) || rejected != strconv.FormatUint(held.RejectedCount, 10) || pending != nil || selected != nil || retained != nil || cursor != nil || !bytes.Equal(terminal, []byte("trigger-only predecessor terminal")) {
		t.Fatal("canceled stop changed progress or retained pending selection")
	}
	if err := tx.QueryRow(f.ctx, frontierQuery, string(held.ID)).Scan(&frontierAfter); err != nil || frontierBefore != frontierAfter {
		t.Fatal("canceled close advanced frontier or renewed authority", err)
	}
	tag, err = tx.Exec(f.ctx, query, args...)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatal("duplicate close incremented canceled generation twice", err)
	}
}
