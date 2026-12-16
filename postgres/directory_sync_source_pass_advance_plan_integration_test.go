//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Measure only the changed generation statements, not authorization, source
// reads or complete Advance latency. The existing database helper creates and
// removes a dedicated database on the explicitly configured isolated server.
func TestDirectorySourcePassAdvanceRepresentativePlans(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	conn := samlSubjectQueryDatabase(t, ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := tx.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
			t.Error("rollback Advance representative fixture", err)
		}
	})
	for _, sql := range []string{providerSQL, directorySyncGenerationSQL, directorySyncMixedCustodySQL,
		directorySourcePassFrontierSQL, directorySourcePassSelectedHoldSQL} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal("install native Advance query schema and triggers", err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 SELECT CASE WHEN n=0 THEN 'advance-plan-dense' ELSE 'advance-plan-sparse-'||n::text END,
 'advance-plan-org','advance-plan-provider',sha256(convert_to('advance-plan-issuer','UTF8')),decode('01','hex'),3,1
 FROM generate_series(0,4000) n`); err != nil || tag.RowsAffected() != 4001 {
		t.Fatal("seed representative Advance provider owners", err)
	}
	predecessor := bytes.Repeat([]byte{1}, 32)
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.directory_sync_generations
 (tenant_id,organization_id,provider_id,connection_id,generation,generation_id,provider_version,mapping_version,
 version,mode,state,checkpoint,initial_checkpoint,read_count,applied_count,rejected_count)
 SELECT CASE WHEN n<=16000 THEN 'advance-plan-dense' ELSE 'advance-plan-sparse-'||(n-16000)::text END,
 'advance-plan-org','advance-plan-provider','advance-plan-connection',n,lpad(n::text,22,'0'),5,3,6,'apply',
 CASE WHEN n IN (16000,20000) THEN 'running' ELSE 'finished' END,$1,$1,11,7,4
 FROM generate_series(1,20000) n`, predecessor); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed dense history and sparse generation owners", err)
	}
	// timestamptz storage truncates to microseconds; use that exact value in
	// every CAS binding, as the real frontier reader does after reconstruction.
	deadline := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Microsecond)
	if tag, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations
 SET version=7,source_pass_connection_version=2,source_pass_epoch=23,source_pass_valid_until=$1,source_pass_phase='users'
 WHERE generation_id IN ('0000000000000000016000','0000000000000000020000')`, deadline); err != nil || tag.RowsAffected() != 2 {
		t.Fatal("install exact running source-pass predecessors", err)
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.providers; ANALYZE sso_providers.directory_sync_generations; SET LOCAL statement_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var total, dense, sparse int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 count(*) FILTER(WHERE tenant_id='advance-plan-dense'),count(*) FILTER(WHERE tenant_id='advance-plan-sparse-4000'),
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod)) ORDER BY attnum)::text
 FROM pg_attribute WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid='sso_providers.directory_sync_generations'::regclass AND indisvalid AND indisready)
 FROM sso_providers.directory_sync_generations`).Scan(&engine, &total, &dense, &sparse, &columns, &indexes); err != nil || total != 20000 || dense != 16000 || sparse != 1 {
		t.Fatal("inspect representative Advance database context", total, dense, sparse, err)
	}
	t.Logf("PostgreSQL=%s generations=%d dense source=%d sparse source=%d; 4000 sparse tenants; columns=%s indexes=%s; normal planner, fresh statistics, warm serial isolated database; no concurrent writer", engine, total, dense, sparse, columns, indexes)
	for _, scope := range []struct {
		name, tenant string
		ordinal      int
	}{{"dense", "advance-plan-dense", 16000}, {"sparse", "advance-plan-sparse-4000", 20000}} {
		id := fmt.Sprintf("%022d", scope.ordinal)
		key := []any{id, scope.tenant, "advance-plan-org", "advance-plan-provider", "advance-plan-connection", fmt.Sprint(scope.ordinal), "3", "5", predecessor, "7"}
		statements := directoryAdvancePlanStatements(key, deadline)
		for _, statement := range statements {
			for _, variant := range []string{"exact", "missing-generation", "denied-checkpoint"} {
				t.Run(scope.name+"/"+statement.name+"/"+variant, func(t *testing.T) {
					if _, err := tx.Exec(ctx, "SAVEPOINT advance_plan_case"); err != nil {
						t.Fatal(err)
					}
					for _, setup := range statement.setup {
						if tag, err := tx.Exec(ctx, setup.sql, setup.args...); err != nil || tag.RowsAffected() != 1 {
							t.Fatal("prepare actual predecessor through native SQL", statement.name, err)
						}
					}
					args := slices.Clone(statement.args)
					want := int64(1)
					switch variant {
					case "missing-generation":
						args[0], want = "9999999999999999999999", 0
					case "denied-checkpoint":
						args[8], want = bytes.Repeat([]byte{9}, 32), 0
					}
					measureDirectoryAdvanceStatement(t, ctx, tx, statement, args, want)
					if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT advance_plan_case; RELEASE SAVEPOINT advance_plan_case"); err != nil {
						t.Fatal("rollback representative Advance case", err)
					}
				})
			}
		}
	}
	t.Log("new statements have no invented baseline: one instrumented plan and three warm serial complete client-wall samples per statement/case; writes and locks roll back; timings exclude setup, parameter encoding for Work, savepoints and state checks; excludes pool acquisition, cold I/O, contention and complete Advance latency. Native consumer journeys separately establish authorization/custody and operation amplification.")
}

type directoryAdvancePlanStatement struct {
	name, sql string
	args      []any
	native    bool // Raw pool Query/Exec, rather than kernel Work.ExecParams.
	query     bool
	setup     []directoryAdvancePlanStatement
}

func directoryAdvancePlanStatements(key []any, deadline time.Time) []directoryAdvancePlanStatement {
	appendArgs := func(base []any, more ...any) []any { return append(slices.Clone(base), more...) }
	marker := bytes.Repeat([]byte{2}, 32)
	// Noncompressible synthetic custody approximates a multi-child selected
	// page without mistaking arbitrary bytes for authenticated native authority.
	original, terminal := make([]byte, 32768), make([]byte, 4096)
	for _, value := range [][]byte{original, terminal} {
		for offset := 0; offset < len(value); offset += sha256.Size {
			digest := sha256.Sum256([]byte(fmt.Sprint(offset)))
			copy(value[offset:], digest[:])
		}
	}
	checkpoint := bytes.Repeat([]byte{4}, 32)
	var absent []byte
	prepared := directoryAdvancePlanStatement{name: "retain-proposal", sql: directoryRetainSourcePassProposalSQL, native: true,
		args: appendArgs(key, marker, original, "2", "23", deadline, "users", absent, absent, deadline)}
	// generationArgs places the held marker at $10, before the original's version.
	holdArgs := appendArgs(key[:9], marker, original, "7", "2", "23", deadline, "users", absent, absent)
	hold := directoryAdvancePlanStatement{name: "first-hold", sql: directoryHoldSelectedSourcePassPageSQL, args: holdArgs}
	heldKey := slices.Clone(key)
	heldKey[9] = "8"
	effectArgs := appendArgs(heldKey, marker, original, checkpoint, "1", "11", "7", "4", "2", "23", deadline,
		"users", absent, absent, "groups-start", absent, terminal)
	effect := directoryAdvancePlanStatement{name: "settle-effects", sql: directorySourcePassAdvanceEffectsSQL, args: effectArgs}
	successorKey := slices.Clone(heldKey)
	successorKey[8], successorKey[9] = checkpoint, "9"
	cancelKey := slices.Clone(heldKey)
	cancelKey[9] = "9"
	cancelState := directoryAdvancePlanStatement{sql: "UPDATE sso_providers.directory_sync_generations SET state='canceling',version=version+1 WHERE generation_id=$1", args: []any{key[0]}}
	groupsStart := directoryAdvancePlanStatement{name: "no-effect-frontier-CAS", sql: directorySourcePassAdvanceSQL,
		args: appendArgs(key, "2", "23", deadline, "groups-start", absent, "users", absent, terminal, absent)}
	groupsStartKey := slices.Clone(key)
	groupsStartKey[9] = "8"
	// Retain the same structural terminal through both existing frontier CAS
	// transitions; Finish preserves that checkpoint and all three counters.
	finishTerminal := directoryAdvancePlanStatement{sql: directorySourcePassAdvanceSQL,
		args: appendArgs(groupsStartKey, "2", "23", deadline, "inventory-exhausted", absent, "groups-start", absent, terminal, terminal)}
	finishKey := slices.Clone(key)
	finishKey[9] = "9"
	finishArgs := appendArgs(finishKey, "2", "23", deadline, terminal, "11", "7", "4")
	finishUpdate := directoryAdvancePlanStatement{name: "finish-update", sql: directorySourcePassFinishUpdateSQL, args: finishArgs}
	finishedArgs := slices.Clone(finishArgs)
	finishedArgs[9] = "10"
	return []directoryAdvancePlanStatement{
		{name: "inspect-new", sql: directoryInspectNewSourcePassPageSQL, args: key, native: true, query: true},
		{name: "inspect-prepared", sql: directoryInspectNewSourcePassPageSQL, args: key, native: true, query: true, setup: []directoryAdvancePlanStatement{prepared}},
		{name: "inspect-held", sql: directoryInspectHeldSourcePassPageSQL, args: heldKey, native: true, query: true, setup: []directoryAdvancePlanStatement{prepared, hold}},
		{name: "inspect-canceling", sql: directoryInspectCanceledSourcePassPageSQL, args: cancelKey, native: true, query: true, setup: []directoryAdvancePlanStatement{prepared, hold, cancelState}},
		prepared,
		{name: hold.name, sql: hold.sql, args: holdArgs, setup: []directoryAdvancePlanStatement{prepared}},
		{name: "continue-held", sql: directoryContinueSelectedSourcePassPageSQL, args: holdArgs, query: true, setup: []directoryAdvancePlanStatement{prepared, hold}},
		{name: "no-effect-counters", sql: directorySourcePassAdvanceCountersSQL, args: appendArgs(key, "11", "7", "4"), query: true},
		{name: "frontier-read", sql: directorySourcePassReadSQL, args: key, query: true},
		groupsStart,
		{name: effect.name, sql: effect.sql, args: effectArgs, setup: []directoryAdvancePlanStatement{prepared, hold}},
		{name: "effect-successor", sql: directorySourcePassAdvanceEffectsSuccessorSQL,
			args: appendArgs(successorKey, "12", "8", "4", "2", "23", deadline, "groups-start", absent, terminal), query: true,
			setup: []directoryAdvancePlanStatement{prepared, hold, effect}},
		{name: "cancel-selected", sql: directorySourcePassAdvanceCanceledSQL,
			args:  appendArgs(cancelKey, marker, original, checkpoint, "1", "1", "0", "11", "7", "4", "2", "23", deadline, "users", absent, absent, deadline),
			setup: []directoryAdvancePlanStatement{prepared, hold, cancelState}},
		{name: "finish-inspect", sql: directorySourcePassFinishInspectSQL, args: finishKey, native: true, query: true,
			setup: []directoryAdvancePlanStatement{groupsStart, finishTerminal}},
		{name: "finish-lock", sql: directorySourcePassFinishLockSQL, args: finishArgs, query: true,
			setup: []directoryAdvancePlanStatement{groupsStart, finishTerminal}},
		{name: finishUpdate.name, sql: finishUpdate.sql, args: finishArgs,
			setup: []directoryAdvancePlanStatement{groupsStart, finishTerminal}},
		{name: "finish-successor", sql: directorySourcePassFinishSuccessorSQL, args: finishedArgs, query: true,
			setup: []directoryAdvancePlanStatement{groupsStart, finishTerminal, finishUpdate}},
	}
}

func measureDirectoryAdvanceStatement(t *testing.T, ctx context.Context, tx pgx.Tx, statement directoryAdvancePlanStatement, args []any, want int64) {
	t.Helper()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	types, bindings := make([]string, len(args)), make([]string, len(args))
	codecs := pgtype.NewMap()
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
		if value, ok := arg.([]byte); ok {
			bindings[i] = fmt.Sprintf("bytea(length=%d,sha256=%x)", len(value), sha256.Sum256(value))
		} else {
			bindings[i] = fmt.Sprint(arg)
		}
		if statement.native {
			continue
		}
		formats[i] = pgtype.BinaryFormatCode
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case []byte:
			oids[i] = pgtype.ByteaOID
		case time.Time:
			oids[i] = pgtype.TimestamptzOID
		default:
			t.Fatal("unsupported actual Work binding", i, types[i])
		}
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			t.Fatal("encode actual Work primitive", i, err)
		}
	}
	for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
		if statement.native {
			description, err := tx.Conn().Prepare(ctx, "", prefix+statement.sql)
			if err != nil {
				t.Fatal("describe native pgx bindings", err)
			}
			t.Logf("native pgx parameter OIDs=%v", description.ParamOIDs)
		} else {
			description, err := tx.Conn().PgConn().Prepare(ctx, "", prefix+statement.sql, oids)
			if err != nil || description == nil || !slices.Equal(description.ParamOIDs, oids) {
				t.Fatal("prepare actual Work OIDs", err)
			}
		}
	}
	t.Logf("exact SQL=%s Go binding types=%v synthetic bindings=%v; native pgx=%t Work OIDs=%v formats=%v", statement.sql, types, bindings, statement.native, oids, formats)
	var samples [3]time.Duration
	for sample := range 4 {
		if _, err := tx.Exec(ctx, "SAVEPOINT advance_plan_sample"); err != nil {
			t.Fatal(err)
		}
		before := directoryAdvancePlanRow(t, ctx, tx, statement.args[0])
		sql := statement.sql
		if sample == 0 {
			sql = "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + sql
		}
		start := time.Now()
		var plan []byte
		var rows int64
		var tag pgconn.CommandTag
		if statement.native {
			if sample == 0 {
				if err := tx.QueryRow(ctx, sql, args...).Scan(&plan); err != nil {
					t.Fatal("explain native pgx statement", err)
				}
			} else if statement.query {
				result, err := tx.Query(ctx, sql, args...)
				if err != nil {
					t.Fatal("query native pgx statement", err)
				}
				for result.Next() {
					rows++
				}
				err = result.Err()
				result.Close()
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var err error
				tag, err = tx.Exec(ctx, sql, args...)
				if err != nil {
					t.Fatal("exec native pgx statement", err)
				}
			}
		} else {
			result := tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil).Read()
			if result.Err != nil {
				t.Fatal("execute actual Work binary transport", result.Err)
			}
			rows, tag = int64(len(result.Rows)), result.CommandTag
			if sample == 0 {
				if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("missing Work statement plan")
				}
				plan = result.Rows[0][0]
			}
		}
		elapsed := time.Since(start)
		after := directoryAdvancePlanRow(t, ctx, tx, statement.args[0])
		unchanged := statement.query || want == 0
		if unchanged != bytes.Equal(before, after) {
			t.Fatal("measured statement changed the wrong predecessor", statement.name, want)
		}
		if sample == 0 {
			assertDirectoryAdvancePlan(t, plan, want)
		} else {
			samples[sample-1] = elapsed
			if statement.query && rows != want || !statement.query && tag.RowsAffected() != want {
				t.Fatal("Advance statement changed expected row outcome", rows, tag, want)
			}
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT advance_plan_sample; RELEASE SAVEPOINT advance_plan_sample"); err != nil {
			t.Fatal("rollback measured statement", err)
		}
	}
	t.Logf("three warm complete client-wall samples=%v expected selected/affected=%d", samples, want)
}

func directoryAdvancePlanRow(t *testing.T, ctx context.Context, tx pgx.Tx, id any) []byte {
	t.Helper()
	var row []byte
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(g)::text FROM sso_providers.directory_sync_generations g WHERE generation_id=$1`, id).Scan(&row); err != nil {
		t.Fatal("observe measured predecessor outside timing", err)
	}
	return row
}

func assertDirectoryAdvancePlan(t *testing.T, encoded []byte, want int64) {
	t.Helper()
	// Retain the complete native JSON, including index conditions, buffer work
	// and trigger time; the reused plan type supplies bounded cardinality checks.
	var plans []struct {
		Plan samlSubjectQueryPlan `json:"Plan"`
	}
	if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode native Advance plan", err)
	}
	lookups, examined := 0, float64(0)
	var inspect func(samlSubjectQueryPlan)
	inspect = func(node samlSubjectQueryPlan) {
		if node.Relation == "directory_sync_generations" && node.NodeType != "ModifyTable" {
			lookups++
			examined += (node.Rows + node.Filtered) * node.Loops
			if !slices.Contains([]string{"directory_sync_generations_pkey", "directory_sync_generations_generation_id_key", "sso_directory_sync_one_open_generation"}, node.Index) || node.Rows*node.Loops != float64(want) {
				t.Fatal("Advance lost exact indexed generation lookup", node.NodeType, node.Index, node.Rows, node.Loops, want)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if lookups != 1 || examined > 1 {
		t.Fatal("Advance exceeded one examined target generation", lookups, examined)
	}
	t.Logf("expected selected/affected=%d examined=%g complete synthetic plan=%s", want, examined, encoded)
}
