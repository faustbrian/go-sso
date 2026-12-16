//go:build integration

package postgres_test

import (
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// This is trigger-level storage evidence, not public Advance Work acceptance.
// Actual native child receipts and a genuine sealed v2 original supply the
// pending identity and exact checkpoint/counter projection. Opaque terminal
// bytes test the guard's structural rewrap boundary, not SCIM authentication.
func TestNativeDirectorySourcePassSelectedGuardAcceptsExactHeldSettlement(t *testing.T) {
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
	original, err := j.config.Source.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	page, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, original, scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ApplyGeneration(f.ctx, j.request)
	if err != nil {
		t.Fatal("obtain real native original child outcomes", err)
	}
	for _, receipt := range result.ChildOutcomes {
		if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil {
			t.Fatal("fixture did not settle real original effects")
		}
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
	frontierMigrations, err := (ssopg.DirectorySyncSourcePassFrontierMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(frontierMigrations) != 1 {
		t.Fatal("load actual bundled frontier migration", err, len(frontierMigrations))
	}
	if _, err := tx.Exec(f.ctx, frontierMigrations[0].UpSQL()); err != nil {
		t.Fatal("install actual bundled frontier migration", err)
	}
	held := j.generation
	held.State, held.Version = ssopg.DirectorySyncReconciling, g.Version+3
	marker, ciphertext, args := ssopg.DirectorySourcePassSelectedGuardFixtureForTest(t, held, j.batch, bindings, page.Epoch.Revision, j.config.AuthorityNamespace, result)
	defer clear(ciphertext)
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET checkpoint=$2,
 read_count=$3::numeric,applied_count=$4::numeric,rejected_count=$5::numeric WHERE generation_id=$1`,
		string(g.ID), held.Checkpoint[:], strconv.FormatUint(held.ReadCount, 10), strconv.FormatUint(held.AppliedCount, 10),
		strconv.FormatUint(held.RejectedCount, 10)); err != nil {
		t.Fatal("restore only native generation predecessor for trigger storage fixture", err)
	}
	if _, err := tx.Exec(f.ctx, "SAVEPOINT selected_guard_legacy"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='reconciling',version=$2::numeric,
 pending_batch=$3,pending_original=$4 WHERE generation_id=$1`, string(g.ID), strconv.FormatUint(held.Version, 10), marker, ciphertext); err != nil {
		t.Fatal("preserve ordinary no-marker held original", err)
	}
	legacy, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassAdvanceEffectsSQLForTest, args...)
	if err != nil || legacy.RowsAffected() != 0 {
		t.Fatal("pending bytes alone selected a page settlement", err)
	}
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT selected_guard_legacy"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, "RELEASE SAVEPOINT selected_guard_legacy"); err != nil {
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
	state := func() string {
		t.Helper()
		var encoded string
		if err := tx.QueryRow(f.ctx, `SELECT to_jsonb(g)::text FROM sso_providers.directory_sync_generations g WHERE generation_id=$1`, string(g.ID)).Scan(&encoded); err != nil {
			t.Fatal("observe selected guard storage state", err)
		}
		return encoded
	}
	denied := func(suffix string, values ...any) {
		t.Helper()
		before := state()
		if _, err := tx.Exec(f.ctx, "SAVEPOINT selected_guard_denial"); err != nil {
			t.Fatal(err)
		}
		parameters := append([]any{string(g.ID)}, values...)
		_, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET `+suffix+` WHERE generation_id=$1`, parameters...)
		failure, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || failure.Code != "23514" {
			t.Fatal("expected selected guard check violation", suffix, err)
		}
		if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT selected_guard_denial"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, "RELEASE SAVEPOINT selected_guard_denial"); err != nil {
			t.Fatal(err)
		}
		if state() != before {
			t.Fatal("rejected selected transition changed retained storage state")
		}
	}
	denied("state='reconciling',version=version+1,pending_batch=$2,pending_original=$3", marker, ciphertext)
	denied("checkpoint=$2,read_count=read_count+1,applied_count=applied_count+1,version=version+1", args[12])
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='reconciling',version=$2::numeric,
 checkpoint=$3,pending_batch=$4,source_pass_pending_page=$4,pending_original=$5,read_count=$6::numeric,applied_count=$7::numeric,rejected_count=$8::numeric
 WHERE generation_id=$1`, string(g.ID), strconv.FormatUint(held.Version, 10), held.Checkpoint[:], marker, ciphertext,
		strconv.FormatUint(held.ReadCount, 10), strconv.FormatUint(held.AppliedCount, 10), strconv.FormatUint(held.RejectedCount, 10)); err != nil {
		t.Fatal("install exact selected v2 held storage fixture", err)
	}
	denied("source_pass_pending_page=decode(repeat('ab',32),'hex')")
	denied("pending_original=pending_original||decode('00','hex')")
	denied("source_pass_valid_until=source_pass_valid_until+interval '1 microsecond'")
	denied("source_pass_pending_page=NULL")
	denied("state='canceled',pending_batch=NULL,pending_original=NULL,source_pass_pending_page=NULL,version=version+1")
	if _, err := tx.Exec(f.ctx, "SAVEPOINT selected_guard_cancel"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='canceling',version=version+1
 WHERE generation_id=$1`, string(g.ID)); err != nil {
		t.Fatal("preserve selected original while canceling", err)
	}
	denied("state='running',checkpoint=decode(repeat('bc',32),'hex'),pending_batch=NULL,pending_original=NULL,source_pass_pending_page=NULL,version=version+1,source_pass_phase='inventory-exhausted'")
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='canceled',pending_batch=NULL,
 pending_original=NULL,source_pass_pending_page=NULL,version=version+1 WHERE generation_id=$1`, string(g.ID)); err != nil {
		t.Fatal("terminal cancellation must clear selected original without page progress", err)
	}
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT selected_guard_cancel"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, "RELEASE SAVEPOINT selected_guard_cancel"); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassAdvanceEffectsSQLForTest, args...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("guard rejected genuine selected held-to-settled checkpoint/counter/frontier form", err)
	}
}
