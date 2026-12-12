//go:build integration

package postgres_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type pendingMixedGenerationPlanNode struct {
	NodeType string                           `json:"Node Type"`
	Relation string                           `json:"Relation Name"`
	Index    string                           `json:"Index Name"`
	Rows     float64                          `json:"Actual Rows"`
	Loops    float64                          `json:"Actual Loops"`
	Filtered float64                          `json:"Rows Removed by Filter"`
	Plans    []pendingMixedGenerationPlanNode `json:"Plans"`
}

func TestNativeDirectoryMixedPendingRecoveryUsesExactOpenSourceIndex(t *testing.T) {
	j := newRetainedPendingMixedJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	const history = 20000
	populateDirectoryGroupQueryHistory(t, x, history)
	var commitment, original []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(j.generation.ID)).Scan(&commitment, &original); err != nil {
		t.Fatal("retain the genuine original only for rollback query measurement", err)
	}
	defer clear(original)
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
	result, err := worker.ResumePendingGeneration(f.ctx, j.generation.Provider)
	elapsed := time.Since(started)
	if err != nil || len(result.ChildOutcomes) != 2 || result.Checkpoint == ([32]byte{}) {
		t.Fatal("resume the native retained original at representative history", err)
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	var captured providerQuery
	for _, query := range queries {
		if strings.HasPrefix(query.sql, "SELECT generation_id FROM sso_providers.directory_sync_generations") &&
			(captured.sql == "" || len(query.oids) > len(captured.oids)) {
			captured = query
		}
	}
	wantArgs := []any{string(j.scope.TenantID), string(j.scope.OrganizationID), string(j.generation.Provider), j.scope.ConnectionID}
	if captured.sql == "" || !reflect.DeepEqual(captured.args, wantArgs) {
		t.Fatal("native recovery did not execute the four exact source string bindings")
	}
	var server, columns, indexes string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod)) ORDER BY attnum)::text
 FROM pg_attribute WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='sso_providers' AND tablename='directory_sync_generations')`).Scan(&server, &columns, &indexes); err != nil {
		t.Fatal("inspect the actual pending-recovery schema", err)
	}
	t.Logf("PostgreSQL=%s historical generations=%d (17999 on exact source, sparse connections have 20); columns=%s; indexes=%s; owning native recovery=%s SQL-calls=%d; no predecessor query, one incremental lookup",
		server, history, columns, indexes, elapsed, len(queries))
	for _, density := range []string{"dense", "sparse"} {
		for _, partition := range []string{"reconciling", "canceling", "foreign tenant", "foreign organization", "foreign provider", "foreign connection", "running", "finished", "no original"} {
			measurePendingMixedGenerationQuery(t, j, captured, density, partition, commitment, original)
		}
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
}

func measurePendingMixedGenerationQuery(t *testing.T, j directoryMixedJourney, captured providerQuery, density, partition string, commitment, original []byte) {
	t.Helper()
	f := j.fixture.provider.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(f.ctx); err != nil {
			t.Error("rollback pending lookup measurement", err)
		}
	}()
	args := slices.Clone(captured.args)
	if density == "sparse" {
		args[3] = "test-source-1"
	}
	state, pending, retained := "reconciling", commitment, original
	switch partition {
	case "canceling":
		state = "canceling"
	case "running", "finished":
		state, pending, retained = partition, nil, nil
	case "no original":
		retained = nil
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state=$2,pending_batch=$3,pending_original=$4,connection_id=$5 WHERE generation_id=$1`,
		string(j.generation.ID), state, pending, retained, args[3]); err != nil {
		t.Fatal("restore only the original row inside rollback measurement", err)
	}
	for axis, name := range []string{"tenant", "organization", "provider", "connection"} {
		if partition == "foreign "+name {
			args[axis] = "pending-recovery-missing-source"
		}
	}
	bound := nativeProviderGrantRevocationWireBindings(t, f, tx, providerQuery{tracedQuery: tracedQuery{sql: captured.sql, args: args}})
	if !slices.Equal(bound.oids, []uint32{25, 25, 25, 25}) {
		t.Fatal("pending recovery did not bind four PostgreSQL text identifiers", bound.oids)
	}
	want := 0
	if partition == "reconciling" || partition == "canceling" {
		want = 1
	}
	explained := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
	if explained.Err != nil || len(explained.Rows) != 1 || len(explained.Rows[0]) != 1 {
		t.Fatal("explain the exact typed pending lookup", explained.Err)
	}
	var plans []struct {
		Plan pendingMixedGenerationPlanNode `json:"Plan"`
	}
	if err := json.Unmarshal(explained.Rows[0][0], &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode the pending lookup plan", err)
	}
	lookups, examined := 0, float64(0)
	var inspect func(pendingMixedGenerationPlanNode)
	inspect = func(node pendingMixedGenerationPlanNode) {
		if node.Relation == "directory_sync_generations" {
			lookups++
			examined += (node.Rows + node.Filtered) * node.Loops
			if node.Index != "sso_directory_sync_one_open_generation" || node.Rows*node.Loops != float64(want) {
				t.Fatal("pending recovery did not select only the exact existing open-source index", density, partition, node.NodeType, node.Index)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if lookups != 1 || examined > 1 {
		t.Fatal("pending recovery examined more than the one exact source", density, partition, lookups, examined)
	}
	var samples [3]time.Duration
	for sample := range samples {
		started := time.Now()
		rows := tx.Conn().PgConn().ExecParams(f.ctx, bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
		samples[sample] = time.Since(started)
		if rows.Err != nil || len(rows.Rows) != want || (want == 1 && (len(rows.Rows[0]) != 1 || string(rows.Rows[0][0]) != string(j.generation.ID))) {
			t.Fatal("typed pending lookup selected foreign, unretained or closed work", density, partition, rows.Err)
		}
	}
	t.Logf("%s %s pending lookup: OIDs=%v rows=%d examined=%g plan=%s warm statement samples=%v; setup/rollback excluded, no concurrent load, not production p99",
		density, partition, bound.oids, want, examined, explained.Rows[0][0], samples)
}
