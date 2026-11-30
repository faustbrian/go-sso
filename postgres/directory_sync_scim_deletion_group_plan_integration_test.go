//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestDirectoryReconcileSCIMDeletionGroupRepresentativePlans(t *testing.T) {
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
			t.Error("rollback deletion settlement plan fixture", err)
		}
	})
	for _, sql := range []string{providerSQL, directorySyncGenerationSQL} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal("install source-owned deletion settlement schema", err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 SELECT CASE WHEN n=0 THEN 'deletion-plan-dense' ELSE 'deletion-plan-sparse-'||n::text END,
 'deletion-plan-org','deletion-plan-provider',sha256(convert_to('deletion-plan-issuer','UTF8')),decode('01','hex'),3,1
 FROM generate_series(0,4000) n`); err != nil || tag.RowsAffected() != 4001 {
		t.Fatal("seed actual deletion settlement provider owners", err)
	}
	predecessor, held, successor := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.directory_sync_generations
 (tenant_id,organization_id,provider_id,connection_id,generation,generation_id,provider_version,mapping_version,
 version,mode,state,checkpoint,initial_checkpoint,pending_batch,read_count,applied_count,rejected_count)
 SELECT CASE WHEN n<=16000 THEN 'deletion-plan-dense' ELSE 'deletion-plan-sparse-'||(n-16000)::text END,
 'deletion-plan-org','deletion-plan-provider','deletion-plan-connection',n,lpad(n::text,22,'0'),5,3,7,'apply',
 CASE WHEN n IN (16000,20000) THEN 'reconciling' ELSE 'finished' END,$1,$1,
 CASE WHEN n IN (16000,20000) THEN $2::bytea ELSE NULL END,11,7,4
 FROM generate_series(1,20000) n`, predecessor, held); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed dense retained generations and sparse owners", err)
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.providers; ANALYZE sso_providers.directory_sync_generations; SET LOCAL statement_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var total, dense, sparse int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 count(*) FILTER(WHERE tenant_id='deletion-plan-dense'),
 count(*) FILTER(WHERE tenant_id='deletion-plan-sparse-4000'),
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod)) ORDER BY attnum)::text
 FROM pg_attribute WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid='sso_providers.directory_sync_generations'::regclass AND indisvalid AND indisready)
 FROM sso_providers.directory_sync_generations`).Scan(&engine, &total, &dense, &sparse, &columns, &indexes); err != nil || total != 20000 || dense != 16000 || sparse != 1 {
		t.Fatal("inspect representative deletion settlement distribution", total, dense, sparse, err)
	}
	t.Logf("PostgreSQL=%s generations=%d dense exact source=%d sparse exact source=%d; 4000 sparse tenants; source-owned columns=%s usable indexes=%s; normal planner, fresh statistics, warm serial isolated database, no concurrent writer", engine, total, dense, sparse, columns, indexes)
	oids := []uint32{25, 25, 25, 25, 25, 25, 25, 25, 17, 17, 17, 25}
	for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
		description, err := conn.PgConn().Prepare(ctx, "", prefix+directoryReconcileSCIMDeletionGroupSQL, oids)
		if err != nil || description == nil || !slices.Equal(description.ParamOIDs, oids) {
			t.Fatal("prepare exact deletion settlement Work parameter OIDs", err)
		}
	}
	t.Logf("exact deletion settlement SQL=%s; Work OIDs=%v, all binary parameters, nil/text result formats", directoryReconcileSCIMDeletionGroupSQL, oids)
	for _, scope := range []struct {
		name, tenant string
		ordinal      int
	}{{"dense", "deletion-plan-dense", 16000}, {"sparse", "deletion-plan-sparse-4000", 20000}} {
		for _, state := range []string{"reconciling", "canceling"} {
			type settlementCase struct {
				name     string
				position int
			}
			cases := []settlementCase{{"exact", -1}, {"missing-generation", 0}}
			if scope.name == "dense" && state == "reconciling" {
				for position, name := range []string{"tenant", "organization", "provider", "connection", "ordinal", "mapping-version", "provider-version", "checkpoint", "held-batch"} {
					cases = append(cases, settlementCase{name + "-miss", position + 1})
				}
				cases = append(cases, settlementCase{"row-version-miss", 11})
			}
			for _, selected := range cases {
				t.Run(scope.name+"/"+state+"/"+selected.name, func(t *testing.T) {
					id := fmt.Sprintf("%022d", scope.ordinal)
					if tag, err := tx.Exec(ctx, "UPDATE sso_providers.directory_sync_generations SET state=$2 WHERE generation_id=$1", id, state); err != nil || tag.RowsAffected() != 1 {
						t.Fatal("select held predecessor state", err)
					}
					args := []any{id, scope.tenant, "deletion-plan-org", "deletion-plan-provider", "deletion-plan-connection", fmt.Sprint(scope.ordinal), "3", "5", predecessor, held, successor, "7"}
					want := int64(1)
					if selected.position >= 0 {
						want = 0
						switch selected.position {
						case 0:
							args[0] = "9999999999999999999999"
						case 5, 6, 7, 11:
							args[selected.position] = "999999"
						case 8, 9:
							args[selected.position] = bytes.Repeat([]byte{9}, 32)
						default:
							args[selected.position] = "deletion-plan-missing"
						}
					}
					measureDirectoryDeletionGroupSettlement(t, ctx, tx, id, state, args, oids, predecessor, held, successor, want)
				})
			}
		}
	}
	t.Log("incremental new cursor UPDATE only: one exact SQL/call, at most one examined target row; one EXPLAIN ANALYZE plus three warm complete ExecParams wall samples/case; all writes roll back; excludes acquisition, parameter encoding, setup, state verification, begin/rollback and complete consumer latency; no predecessor baseline, contention, cold-I/O, production-latency or rollout-cost claim")
}

func measureDirectoryDeletionGroupSettlement(t *testing.T, ctx context.Context, tx pgx.Tx, id, state string, args []any, oids []uint32, predecessor, held, successor []byte, want int64) {
	t.Helper()
	codecs := pgtype.NewMap()
	values, formats := make([][]byte, len(args)), make([]int16, len(args))
	for index, arg := range args {
		formats[index] = pgtype.BinaryFormatCode
		var err error
		values[index], err = codecs.Encode(oids[index], formats[index], arg, make([]byte, 0))
		if err != nil {
			t.Fatal("encode exact deletion settlement Work primitive", index, err)
		}
	}
	t.Logf("synthetic exact Work bindings=%v", args)
	var samples [3]time.Duration
	for sample := range 4 {
		if _, err := tx.Exec(ctx, "SAVEPOINT deletion_group_plan_sample"); err != nil {
			t.Fatal(err)
		}
		query := directoryReconcileSCIMDeletionGroupSQL
		if sample == 0 {
			query = "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + query
		}
		start := time.Now()
		reader := tx.Conn().PgConn().ExecParams(ctx, query, values, oids, formats, nil)
		fields := reader.FieldDescriptions()
		result := reader.Read()
		elapsed := time.Since(start)
		if result.Err != nil {
			t.Fatal("execute exact deletion settlement Work wire", result.Err)
		}
		if sample == 0 {
			if len(fields) != 1 || fields[0].Format != pgtype.TextFormatCode || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
				t.Fatal("missing text deletion settlement plan")
			}
			var plans []struct {
				Plan      samlSubjectQueryPlan `json:"Plan"`
				Planning  float64              `json:"Planning Time"`
				Execution float64              `json:"Execution Time"`
			}
			if err := json.Unmarshal(result.Rows[0][0], &plans); err != nil || len(plans) != 1 {
				t.Fatal("decode deletion settlement plan", err)
			}
			lookups, examined := 0, float64(0)
			var inspect func(samlSubjectQueryPlan)
			inspect = func(node samlSubjectQueryPlan) {
				if node.Relation == "directory_sync_generations" && node.NodeType != "ModifyTable" {
					lookups++
					examined += (node.Rows + node.Filtered) * node.Loops
					if !slices.Contains([]string{"directory_sync_generations_pkey", "directory_sync_generations_generation_id_key", "sso_directory_sync_one_open_generation"}, node.Index) {
						t.Fatal("deletion settlement lost primary/unique indexed access", node.NodeType, node.Index)
					}
					if node.Rows*node.Loops != float64(want) {
						t.Fatal("deletion settlement plan selected the wrong number of targets", node.Rows, node.Loops, want)
					}
				}
				for _, child := range node.Plans {
					inspect(child)
				}
			}
			inspect(plans[0].Plan)
			if lookups != 1 || examined > 1 {
				t.Fatal("deletion settlement exceeded one exact-row lookup", lookups, examined)
			}
			safe, err := json.Marshal(plans)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("expected affected=%d examined=%g sanitized plan=%s", want, examined, safe)
		} else {
			samples[sample-1] = elapsed
			if len(fields) != 0 || len(result.Rows) != 0 || result.CommandTag.RowsAffected() != want {
				t.Fatal("deletion settlement changed Work.Exec affected-row outcome", result.CommandTag, want)
			}
		}
		var actualState, version, read, applied, rejected string
		var checkpoint, pending []byte
		err := tx.QueryRow(ctx, `SELECT state,version::text,read_count::text,applied_count::text,rejected_count::text,checkpoint,pending_batch
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, id).Scan(&actualState, &version, &read, &applied, &rejected, &checkpoint, &pending)
		if err != nil {
			t.Fatal("read measured settlement state", err)
		}
		wantState, wantVersion, wantRead, wantApplied, wantCheckpoint, wantPending := state, "7", "11", "7", predecessor, held
		if want == 1 {
			wantState, wantVersion, wantRead, wantApplied, wantCheckpoint, wantPending = "canceled", "8", "12", "8", successor, nil
		}
		if actualState != wantState || version != wantVersion || read != wantRead || applied != wantApplied || rejected != "4" || !bytes.Equal(checkpoint, wantCheckpoint) || !bytes.Equal(pending, wantPending) {
			t.Fatal("deletion settlement did not preserve the exact single-row CAS counters and checkpoint", actualState, version, read, applied, rejected)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT deletion_group_plan_sample; RELEASE SAVEPOINT deletion_group_plan_sample"); err != nil {
			t.Fatal("rollback measured deletion settlement", err)
		}
	}
	t.Logf("three warm complete ExecParams client wall samples=%v; affected rows per sample=%d; excludes parameter encoding, fixture setup, verification and savepoint rollback", samples, want)
}
