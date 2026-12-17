//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestNativeDirectorySourcePassFrontierScopedQueryCost(t *testing.T) {
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	installRetainedMixedCustody(t, j)
	x, f := j.fixture, j.fixture.provider.f
	const historical = 20000
	populateDirectoryGroupQueryHistory(t, x, historical)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassFrontierSQLForTest); err != nil {
		_ = tx.Rollback(f.ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	// Retain the genuine pending original from the existing lost-child fixture;
	// no invented journal, ciphertext or replacement child authority is admitted.
	j.request.Deltas = j.request.Deltas[:2]
	loss, fault := providerLossService(t, f, x.provider.config, "INSERT INTO organization.directory_membership_grants")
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
	partial, err := worker.ApplyGeneration(f.ctx, j.request)
	if !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || partial.Checkpoint != ([32]byte{}) {
		t.Fatal("prepare genuine unresolved child", err)
	}
	var commitment, original []byte
	var heldVersion string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original,version::text
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&commitment, &original, &heldVersion); err != nil {
		t.Fatal(err)
	}
	defer clear(original)
	held := j.generation
	held.Version, err = strconv.ParseUint(heldVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	// The unchanged existing settlement runs with the new guard installed. Its
	// captured native SQL/OIDs are then measured rollback-only, not approximated.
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
	started := time.Now()
	resumed, err := worker.ResumePendingGeneration(f.ctx, j.generation.Provider)
	resumeElapsed := time.Since(started)
	if err != nil || len(resumed.ChildOutcomes) != 2 || resumed.Checkpoint == ([32]byte{}) {
		t.Fatal("ordinary generation recovery changed under the frontier trigger", err)
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	var ordinary providerQuery
	for _, query := range queries {
		// Native settlement uses raw pgx.Tx and its Go-argument query tracer;
		// explicit wire OIDs belong to Work's separate ExecParams path. Keep the
		// real traced native statement even without that Work-only metadata.
		if strings.HasPrefix(query.sql, "UPDATE sso_providers.directory_sync_generations") &&
			strings.Contains(query.sql, "SET state=CASE state WHEN 'canceling'") &&
			(ordinary.sql == "" || len(query.oids) > len(ordinary.oids)) {
			ordinary = query
		}
	}
	if ordinary.sql == "" {
		t.Fatal("ordinary recovery did not expose native settlement SQL and typed bindings")
	}
	measureDirectorySourcePassPlan(t, j, "ordinary unchanged frontier", ordinary, 1, true, commitment, original, held.Version)

	var server, columns, indexes string
	var rows, hot int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod)) ORDER BY attnum)::text FROM pg_attribute
  WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='sso_providers' AND tablename='directory_sync_generations'),
 count(*),count(*) FILTER(WHERE connection_id=$1) FROM sso_providers.directory_sync_generations`, j.scope.ConnectionID).
		Scan(&server, &columns, &indexes, &rows, &hot); err != nil || rows < historical || hot < 18000 {
		t.Fatal("representative generation history or native schema unavailable", err)
	}
	t.Logf("PostgreSQL=%s generations=%d hot-source=%d sparse-source-history=20-21; columns=%s indexes=%s; real recovery=%s calls=%d; isolated warm serial storage cost, not production throughput; provider/source locks, commit, concurrent waits and process restart excluded",
		server, rows, hot, columns, indexes, resumeElapsed, len(queries))
	scope := scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID, ProviderID: string(held.Provider), ConnectionID: j.scope.ConnectionID}
	for _, partition := range []string{"current", "missing", "stale predecessor", "pending original"} {
		// Fresh genuine source metadata supplies the original deadline for each
		// independent measurement; no durable cursor is fabricated or renewed.
		observation, err := j.config.Source.ObserveDirectorySource(f.ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		bindings, err := observation.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		epoch, err := j.config.Source.ReadDirectorySourceEpoch(f.ctx, observation)
		if err != nil || epoch.Revision == 0 {
			t.Fatal("native source epoch", err)
		}
		key := ssopg.DirectorySourcePassPlanKeyForTest(scope, held)
		switch partition {
		case "missing":
			missing, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			key[0] = string(missing)
		case "stale predecessor":
			key[9] = strconv.FormatUint(held.Version+1, 10)
		}
		want := int64(0)
		if partition == "current" {
			want = 1
		}
		advanceArgs := append(append([]any(nil), key...), strconv.FormatUint(bindings.ConnectionVersion, 10), strconv.FormatUint(epoch.Revision, 10),
			bindings.ValidUntil, "users", []byte(nil), nil, []byte(nil), []byte(nil), []byte(nil))
		advance := providerQuery{tracedQuery: tracedQuery{sql: ssopg.DirectorySourcePassAdvanceSQLForTest, args: advanceArgs}}
		readKey := append([]any(nil), key...)
		var seed []providerQuery
		if partition == "current" {
			page, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, observation, scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20})
			if err != nil || page.Complete || page.Epoch != epoch {
				t.Fatal("prepare genuine retained native cursor payload", err)
			}
			sealed, err := j.config.Source.SealDirectoryUserInventoryPageCursor(f.ctx, page.Next)
			if err != nil || len(sealed) == 0 || len(sealed) > 8192 {
				t.Fatal("seal bounded native cursor", err)
			}
			defer clear(sealed)
			continuationArgs := append([]any(nil), advanceArgs...)
			continuationArgs[9], continuationArgs[14], continuationArgs[15] = strconv.FormatUint(held.Version+1, 10), sealed, "users"
			continuation := providerQuery{tracedQuery: tracedQuery{sql: ssopg.DirectorySourcePassAdvanceSQLForTest, args: continuationArgs}}
			seed = []providerQuery{advance, continuation}
			readKey[9] = strconv.FormatUint(held.Version+2, 10)
			t.Logf("current read retains genuine sealed native cursor bytes=%d; schema maximum=8192, maximum-size payload cost not claimed", len(sealed))
		}
		read := providerQuery{tracedQuery: tracedQuery{sql: ssopg.DirectorySourcePassReadSQLForTest, args: readKey}}
		measureDirectorySourcePassPlan(t, j, "read "+partition, read, want, partition == "pending original", commitment, original, held.Version, seed...)
		measureDirectorySourcePassPlan(t, j, "CAS "+partition, advance, want, partition == "pending original", commitment, original, held.Version)
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
}

func measureDirectorySourcePassPlan(t *testing.T, j directoryMixedJourney, label string, query providerQuery, want int64,
	pending bool, commitment, original []byte, version uint64, seed ...providerQuery) {
	t.Helper()
	f := j.fixture.provider.f
	var elapsed []time.Duration
	for range 3 {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if err := tx.Rollback(f.ctx); err != nil {
					t.Error("rollback storage cost sample", err)
				}
			}()
			state := "running"
			var batch, retained []byte
			if pending {
				state, batch, retained = "reconciling", commitment, original
			}
			if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state=$2,pending_batch=$3,pending_original=$4,checkpoint=$5,version=$6::numeric WHERE generation_id=$1`,
				string(j.generation.ID), state, batch, retained, j.generation.Checkpoint[:], strconv.FormatUint(version, 10)); err != nil {
				t.Fatal("restore only measured predecessor inside rollback transaction", err)
			}
			for _, initialization := range seed {
				tag, err := tx.Exec(f.ctx, initialization.sql, initialization.args...)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("retain genuine native cursor only inside measurement transaction", err)
				}
			}
			bound := nativeProviderGrantRevocationWireBindings(t, f, tx, query)
			types := make([]string, len(query.args))
			for i, arg := range query.args {
				types[i] = fmt.Sprintf("%T", arg)
			}
			if _, err := tx.Exec(f.ctx, "SAVEPOINT source_pass_cost"); err != nil {
				t.Fatal(err)
			}
			explainDirectorySourcePassPKPlan(t, f, tx, bound, label)
			if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT source_pass_cost"); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			result := tx.Conn().PgConn().ExecParams(f.ctx, bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
			elapsed = append(elapsed, time.Since(started))
			if result.Err != nil || result.CommandTag.RowsAffected() != want {
				t.Fatal("storage result cardinality", label, result.CommandTag.RowsAffected(), want, result.Err)
			}
			if strings.HasPrefix(query.sql, "SELECT") && int64(len(result.Rows)) != want {
				t.Fatal("storage read cardinality", label)
			}
			t.Logf("%s SQL=%s Go-types=%v OIDs=%v formats=%v; no parameter values retained in output", label, query.sql, types, bound.oids, bound.formats)
		}()
	}
	sort.Slice(elapsed, func(i, j int) bool { return elapsed[i] < elapsed[j] })
	t.Logf("%s three warm serial client executions min=%s median=%s max=%s; setup/EXPLAIN/rollback/commit excluded; selected generation statement only, native Work clock and authorization excluded", label, elapsed[0], elapsed[1], elapsed[2])
}

func explainDirectorySourcePassPKPlan(t *testing.T, f *orgFixture, tx pgx.Tx, query providerQuery, label string) {
	t.Helper()
	result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.values, query.oids, query.formats, nil).Read()
	if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatal("explain native storage SQL", label, result.Err)
	}
	var plans []struct {
		Plan      pendingMixedGenerationPlanNode `json:"Plan"`
		Execution float64                        `json:"Execution Time"`
		Triggers  []struct {
			Name  string  `json:"Trigger Name"`
			Calls float64 `json:"Calls"`
			Time  float64 `json:"Time"`
		} `json:"Triggers"`
	}
	if err := json.Unmarshal(result.Rows[0][0], &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode storage cost plan", label, err)
	}
	found := false
	var visit func(pendingMixedGenerationPlanNode)
	visit = func(node pendingMixedGenerationPlanNode) {
		if node.Relation == "directory_sync_generations" {
			if node.NodeType == "Seq Scan" || node.Rows+node.Filtered > 1 || node.Loops > 1 {
				t.Fatal("storage lookup examined beyond its unique generation", label, node.NodeType, node.Rows, node.Filtered, node.Loops)
			}
			if node.Index == "directory_sync_generations_generation_id_key" {
				found = true
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plans[0].Plan)
	if !found {
		t.Fatal("storage plan did not use existing unique generation identity", label)
	}
	for _, trigger := range plans[0].Triggers {
		if trigger.Calls > 1 {
			t.Fatal("single-row storage query amplified trigger calls", label, trigger.Name, trigger.Calls)
		}
		t.Logf("%s trigger=%s calls=%g time=%.3fms", label, trigger.Name, trigger.Calls, trigger.Time)
	}
	t.Logf("%s unique-generation plan server execution=%.3fms; at most one candidate row, no history scan", label, plans[0].Execution)
}
