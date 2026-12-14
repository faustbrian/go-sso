//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestNativeDirectoryMixedDiscoveredWithdrawalQueriesStayScopedAtScale(t *testing.T) {
	j, revision := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	withdrawDiscoveredSource(t, j, revision, false)
	populateDirectoryGroupQueryHistory(t, x, 20000)
	trace := new(providerTrace)
	provider, err := tracedProviderService(t, f, x.provider.config, trace).ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := provider.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := admin.WithRetainedMixedChildren(j.config)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if result, err := worker.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget()); err != nil || len(result.ChildOutcomes) != 1 {
		t.Fatal("execute the genuine withdrawal with 20000 retained generations", err)
	}
	elapsed := time.Since(started)
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	captured := make(map[string]providerQuery)
	for _, query := range queries {
		var kind string
		switch {
		case strings.HasPrefix(query.sql, "SELECT generation_id FROM sso_providers.directory_sync_generations"):
			kind = "open lookup"
		case strings.HasPrefix(query.sql, "UPDATE sso_providers.directory_sync_generations") && strings.Contains(query.sql, "pending_original=$11") && strings.Contains(query.sql, "clock_timestamp()<$12"):
			kind = "adoption"
		case strings.HasPrefix(query.sql, "SELECT true FROM sso_providers.directory_sync_generations") && strings.Contains(query.sql, "pending_original=$11"):
			kind = "continuation"
		}
		if kind != "" && (captured[kind].sql == "" || len(query.oids) > len(captured[kind].oids)) {
			captured[kind] = query
		}
	}
	if len(captured) != 3 || len(captured["continuation"].args) != 11 {
		t.Fatal("the native operation must execute all three exact typed discovery queries")
	}
	var server string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version')`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s history=20000 (17999 same source); genuine withdrawal=%s; exact native bindings, serial fixture, not production p99", server, elapsed)
	for _, kind := range []string{"open lookup", "adoption", "continuation"} {
		for _, foreign := range []bool{false, true} {
			measureDiscoveredWithdrawalQuery(t, j, kind, captured[kind], captured["continuation"], foreign)
		}
	}
}

func TestNativeDirectoryMixedDiscoveredWithdrawalCancelQueryStaysScopedAtScale(t *testing.T) {
	j, revision := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	withdrawDiscoveredSource(t, j, revision, false)
	adoptInterruptedDiscoveredWithdrawal(t, j)
	populateDirectoryGroupQueryHistory(t, x, 20000)
	// Retired IDs carry no live scope, command, receipt or authority. They make
	// the additional global-ID absence probe representative without seeding the
	// genuine original or manufacturing any executable custody/result.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired)
 SELECT int8send(n)||int8send(n),true FROM generate_series(1000000::bigint,1019999::bigint) n;
 ANALYZE identity.identity_command_id_claims`); err != nil {
		t.Fatal("populate unrelated retired identifiers for the point-absence plan", err)
	}
	current, err := x.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.sync.CancelExact(f.ctx, current.ID, current.Version); err != nil {
		t.Fatal(err)
	}
	trace := new(providerTrace)
	provider, err := tracedProviderService(t, f, x.provider.config, trace).ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := provider.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := admin.WithRetainedMixedChildren(j.config)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := worker.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget()); !errors.Is(err, sso.ErrDirectoryReconciliation) || len(result.ChildOutcomes) != 0 || result.Checkpoint != ([32]byte{}) {
		t.Fatal("settle only the real canceled unstarted original at representative history", err)
	}
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	var captured providerQuery
	for _, query := range queries {
		if strings.HasPrefix(query.sql, "UPDATE sso_providers.directory_sync_generations") && strings.Contains(query.sql, "pending_original=$12") &&
			(captured.sql == "" || len(query.oids) > len(captured.oids)) {
			captured = query
		}
	}
	if len(captured.args) != 13 {
		t.Fatal("the native cancellation did not execute its exact original-ID absence stop")
	}
	for _, foreign := range []bool{false, true} {
		measureDiscoveredWithdrawalQuery(t, j, "unstarted stop", captured, captured, foreign)
	}
}

func measureDiscoveredWithdrawalQuery(t *testing.T, j discoveredWithdrawalJourney, kind string, query, continuation providerQuery, foreign bool) {
	t.Helper()
	f := j.fixture.provider.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(f.ctx); err != nil {
			t.Error("rollback the exact-query measurement", err)
		}
	}()
	state := "running"
	var commitment, original []byte
	if kind == "continuation" {
		state, commitment, original = "reconciling", continuation.args[9].([]byte), continuation.args[10].([]byte)
	} else if kind == "unstarted stop" {
		state, commitment, original = "canceling", query.args[9].([]byte), query.args[11].([]byte)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state=$2,pending_batch=$3,pending_original=$4,checkpoint=$5,version=1 WHERE generation_id=$1`,
		string(j.generation.ID), state, commitment, original, j.generation.Checkpoint[:]); err != nil {
		t.Fatal("restore only the original row inside rollback query measurement", err)
	}
	if foreign {
		query.args = slices.Clone(query.args)
		axis := 4
		if kind == "open lookup" {
			axis = 3
		}
		query.args[axis] = "discovered-withdrawal-foreign-source"
		query.oids, query.formats, query.values = nil, nil, nil
	}
	bound := nativeProviderGrantRevocationWireBindings(t, f, tx, query)
	if _, err := tx.Exec(f.ctx, "SAVEPOINT discovered_query"); err != nil {
		t.Fatal(err)
	}
	explained := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
	if explained.Err != nil || len(explained.Rows) != 1 || len(explained.Rows[0]) != 1 {
		t.Fatal("explain exact production discovery bindings", kind, explained.Err)
	}
	var plans []struct {
		Plan      pendingMixedGenerationPlanNode `json:"Plan"`
		Execution float64                        `json:"Execution Time"`
	}
	if err := json.Unmarshal(explained.Rows[0][0], &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode only discovery plan metadata", err)
	}
	clear(explained.Rows[0][0])
	var indexes []string
	var claimPoint bool
	examined := float64(0)
	var inspect func(pendingMixedGenerationPlanNode)
	inspect = func(node pendingMixedGenerationPlanNode) {
		if node.Relation == "directory_sync_generations" {
			if node.NodeType == "Seq Scan" || node.NodeType == "Bitmap Heap Scan" {
				t.Fatal("discovery scanned retained generation history", kind)
			}
			examined += (node.Rows + node.Filtered) * node.Loops
			if node.Index != "" {
				indexes = append(indexes, node.Index)
			}
		}
		if node.Relation == "identity_command_id_claims" {
			if node.Index == "" || (node.Rows+node.Filtered)*node.Loops > 1 {
				t.Fatal("unstarted cancellation did not use a bounded indexed global original-ID probe")
			}
			claimPoint = true
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if len(indexes) != 1 || examined > 1 || (kind == "open lookup" && indexes[0] != "sso_directory_sync_one_open_generation") {
		t.Fatal("discovery was not bounded to one indexed original", kind, indexes, examined)
	}
	if kind == "unstarted stop" && !claimPoint {
		t.Fatal("unstarted cancellation lost its original global-claim absence check")
	}
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT discovered_query"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	result := tx.Conn().PgConn().ExecParams(f.ctx, bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
	elapsed := time.Since(started)
	rows := result.CommandTag.RowsAffected()
	if kind != "adoption" && kind != "unstarted stop" {
		rows = int64(len(result.Rows))
	}
	want := int64(1)
	if foreign {
		want = 0
	}
	if result.Err != nil || rows != want {
		t.Fatal("discovery selected a foreign original or lost its exact point row", kind, foreign, rows, result.Err)
	}
	// Raw plans can contain the sealed bytea predicate. Log only plan metadata.
	t.Logf("%s foreign=%t indexes=%v examined=%g claim-point=%t execution=%.3fms native-OIDs=%v warm-statement=%s; setup/rollback excluded", kind, foreign, indexes, examined, claimPoint, plans[0].Execution, bound.oids, elapsed)
}
