//go:build integration

package postgres_test

import (
	"fmt"
	"sort"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

// Genuine committed child receipts and a sealed v2 original supply the native
// projection. Terminal bytes exercise structural storage guards only: this is
// not public Advance/custody acceptance. Ordinary recovery already has its own
// frontier cost test; these new statements have no equivalent old selected API.
func TestNativeDirectorySourcePassSelectedPageScopedQueryCost(t *testing.T) {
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
		t.Fatal("obtain real native original child outcomes", err)
	}
	for _, receipt := range result.ChildOutcomes {
		if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil {
			t.Fatal("storage fixture needs genuine committed original children")
		}
	}
	g, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	const historical = 20000
	populateDirectoryGroupQueryHistory(t, j.fixture, historical)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(f.ctx); err != nil {
			t.Error("rollback selected storage measurements", err)
		}
	}()
	if _, err := tx.Exec(f.ctx, "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	frontier, err := (ssopg.DirectorySyncSourcePassFrontierMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(frontier) != 1 {
		t.Fatal("load actual selected frontier migration", err)
	}
	if _, err := tx.Exec(f.ctx, frontier[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	held := j.generation
	held.State, held.Version = ssopg.DirectorySyncReconciling, g.Version+3
	marker, ciphertext, settleArgs := ssopg.DirectorySourcePassSelectedGuardFixtureForTest(t, held, j.batch, bindings, page.Epoch.Revision, j.config.AuthorityNamespace, result)
	defer clear(ciphertext)
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET checkpoint=$2,
 read_count=$3::numeric,applied_count=$4::numeric,rejected_count=$5::numeric WHERE generation_id=$1`,
		string(g.ID), held.Checkpoint[:], strconv.FormatUint(held.ReadCount, 10), strconv.FormatUint(held.AppliedCount, 10), strconv.FormatUint(held.RejectedCount, 10)); err != nil {
		t.Fatal("restore exact original predecessor", err)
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
	if _, err := tx.Exec(f.ctx, "ANALYZE sso_providers.directory_sync_generations"); err != nil {
		t.Fatal(err)
	}
	var server, columns, indexes string
	var rows, dense int64
	if err := tx.QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod)) ORDER BY attnum)::text FROM pg_attribute
  WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='sso_providers' AND tablename='directory_sync_generations'),
 count(*),count(*) FILTER(WHERE connection_id=$1) FROM sso_providers.directory_sync_generations`, scope.ConnectionID).
		Scan(&server, &columns, &indexes, &rows, &dense); err != nil || rows < historical || dense < 18000 {
		t.Fatal("representative native selected storage shape unavailable", err)
	}
	t.Logf("PostgreSQL=%s generations=%d dense-source=%d sparse-source-history=20-21; columns=%s indexes=%s; analyzed isolated warm serial storage; synthetic history, structural terminal bytes, no public Work/authorization/commit/concurrent-load claim", server, rows, dense, columns, indexes)
	holdArgs := append(append([]any(nil), settleArgs[:9]...), marker, ciphertext, strconv.FormatUint(held.Version-1, 10))
	holdArgs = append(holdArgs, settleArgs[17:23]...)
	prepareArgs := append(append([]any(nil), settleArgs[:9]...), strconv.FormatUint(held.Version-1, 10), marker, ciphertext)
	prepareArgs = append(prepareArgs, settleArgs[17:23]...)
	prepareArgs = append(prepareArgs, bindings.ValidUntil)
	if tag, err := tx.Exec(f.ctx, ssopg.DirectorySelectedPagePrepareSQLForTest, prepareArgs...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retain exact prepared selected original using production SQL", err)
	}
	measureDirectorySelectedStoragePartitions(t, f, tx, ssopg.DirectorySelectedPageHoldSQLForTest, holdArgs, 11, "hold")
	tag, err := tx.Exec(f.ctx, ssopg.DirectorySelectedPageHoldSQLForTest, holdArgs...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("install exact selected hold using production SQL", err)
	}
	measureDirectorySelectedStoragePlan(t, f, tx, providerQuery{tracedQuery: tracedQuery{sql: ssopg.DirectorySelectedPageHoldSQLForTest, args: holdArgs}}, "later child held-original no-op hold", 0)
	measureDirectorySelectedStoragePartitions(t, f, tx, ssopg.DirectorySelectedPageContinueSQLForTest, holdArgs, 11, "continue")
	measureDirectorySelectedStoragePartitions(t, f, tx, ssopg.DirectorySourcePassAdvanceEffectsSQLForTest, settleArgs, 9, "settle")
	for _, changed := range []struct {
		name  string
		index int
		value any
	}{
		{"changed counter", 14, strconv.FormatUint(held.ReadCount+1, 10)},
		{"changed predecessor terminal", 22, []byte("different storage predecessor")},
	} {
		args := append([]any(nil), settleArgs...)
		args[changed.index] = changed.value
		measureDirectorySelectedStoragePlan(t, f, tx, providerQuery{tracedQuery: tracedQuery{sql: ssopg.DirectorySourcePassAdvanceEffectsSQLForTest, args: args}}, changed.name, 0)
	}
	t.Log("new selected path: initial hold write; each later child attempts a no-op hold then continuation check; one atomic settlement write; no synthetic before/after speedup claimed; source/owner queries excluded")
}

func measureDirectorySelectedStoragePartitions(t *testing.T, f *orgFixture, tx pgx.Tx, sql string, original []any, versionIndex int, label string) {
	t.Helper()
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, partition := range []string{"exact original", "missing generation", "stale version"} {
		args := append([]any(nil), original...)
		want := int64(0)
		switch partition {
		case "exact original":
			want = 1
		case "missing generation":
			args[0] = string(missing)
		case "stale version":
			version, err := strconv.ParseUint(args[versionIndex].(string), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			args[versionIndex] = strconv.FormatUint(version+1, 10)
		}
		measureDirectorySelectedStoragePlan(t, f, tx, providerQuery{tracedQuery: tracedQuery{sql: sql, args: args}}, label+" "+partition, want)
	}
}

func measureDirectorySelectedStoragePlan(t *testing.T, f *orgFixture, tx pgx.Tx, query providerQuery, label string, want int64) {
	t.Helper()
	bound := nativeProviderGrantRevocationWireBindings(t, f, tx, query)
	types := make([]string, len(query.args))
	for i, arg := range query.args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("%s SQL=%s Go-types=%v OIDs=%v formats=%v; parameter values excluded", label, query.sql, types, bound.oids, bound.formats)
	elapsed := make([]time.Duration, 0, 3)
	for range 3 {
		if _, err := tx.Exec(f.ctx, "SAVEPOINT selected_storage_cost"); err != nil {
			t.Fatal(err)
		}
		explainDirectorySourcePassPKPlan(t, f, tx, bound, label)
		if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT selected_storage_cost"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		result := tx.Conn().PgConn().ExecParams(f.ctx, bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
		elapsed = append(elapsed, time.Since(started))
		if result.Err != nil || result.CommandTag.RowsAffected() != want {
			t.Fatal("selected storage result cardinality", label, result.CommandTag.RowsAffected(), want, result.Err)
		}
		if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT selected_storage_cost; RELEASE SAVEPOINT selected_storage_cost"); err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(elapsed, func(i, j int) bool { return elapsed[i] < elapsed[j] })
	t.Logf("%s three warm serial native executions min=%s median=%s max=%s; setup/EXPLAIN/rollback/commit excluded", label, elapsed[0], elapsed[1], elapsed[2])
}
