//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDirectorySCIMDeletionWorkRepresentativePlans(t *testing.T) {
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
			t.Error("rollback directory-work plan fixture", err)
		}
	})
	for _, sql := range []string{providerSQL, directorySyncGenerationSQL} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal("install source-owned directory-work schema", err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 SELECT CASE WHEN n=0 THEN 'work-plan-dense' ELSE 'work-plan-sparse-'||n::text END,
 'work-plan-org','work-plan-provider',sha256(convert_to('work-plan-issuer','UTF8')),decode('01','hex'),3,1
 FROM generate_series(0,4000) n`); err != nil || tag.RowsAffected() != 4001 {
		t.Fatal("seed directory-work provider owners", err)
	}
	checkpoint, held := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.directory_sync_generations
 (tenant_id,organization_id,provider_id,connection_id,generation,generation_id,provider_version,mapping_version,
 version,mode,state,checkpoint,initial_checkpoint,pending_batch,read_count,applied_count,rejected_count)
 SELECT CASE WHEN n<=16000 THEN 'work-plan-dense' ELSE 'work-plan-sparse-'||(n-16000)::text END,
 'work-plan-org','work-plan-provider','work-plan-connection',n,
 rtrim(translate(encode(decode(md5(n::text),'hex'),'base64'),'+/','-_'),'='),5,1+n%9,7,'apply',
 CASE WHEN n IN (16000,20000) THEN 'reconciling' ELSE 'finished' END,$1,$1,
 CASE WHEN n IN (16000,20000) THEN $2::bytea ELSE NULL END,11,7,4
 FROM generate_series(1,20000) n`, checkpoint, held); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed dense retained history, varied mapping versions and sparse owners", err)
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.providers; ANALYZE sso_providers.directory_sync_generations; SET LOCAL statement_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var total, dense, sparse int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 count(*) FILTER(WHERE tenant_id='work-plan-dense'),count(*) FILTER(WHERE tenant_id='work-plan-sparse-4000'),
 (SELECT jsonb_agg(jsonb_build_array(attname,format_type(atttypid,atttypmod)) ORDER BY attnum)::text
 FROM pg_attribute WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid='sso_providers.directory_sync_generations'::regclass AND indisvalid AND indisready)
 FROM sso_providers.directory_sync_generations`).Scan(&engine, &total, &dense, &sparse, &columns, &indexes); err != nil || total != 20000 || dense != 16000 || sparse != 1 {
		t.Fatal("inspect representative directory-work distribution", err)
	}
	t.Logf("PostgreSQL=%s generations=%d dense exact source=%d sparse exact source=%d; 4000 sparse tenants; source-owned columns=%s usable indexes=%s; normal planner, fresh statistics, warm serial isolated database, no concurrent writer", engine, total, dense, sparse, columns, indexes)
	for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
		description, err := conn.Prepare(ctx, "", prefix+directorySCIMDeletionWorkSQL)
		if err != nil || description == nil || !slices.Equal(description.ParamOIDs, []uint32{25, 25, 25, 25}) {
			t.Fatal("prepare exact native pgx text bindings", err)
		}
	}
	t.Logf("exact native SELECT=%s; Go bindings are four strings, PostgreSQL OIDs=[25 25 25 25]", directorySCIMDeletionWorkSQL)
	for _, tenant := range []string{"work-plan-dense", "work-plan-sparse-4000"} {
		args := []any{tenant, "work-plan-org", "work-plan-provider", "work-plan-connection"}
		for _, variant := range []struct {
			state DirectorySyncState
			held  bool
		}{{DirectorySyncRunning, false}, {DirectorySyncRunning, true}, {DirectorySyncReconciling, true}, {DirectorySyncCanceling, true}} {
			var pending []byte
			if variant.held {
				pending = held
			}
			if tag, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET state=$2,pending_batch=$3
 WHERE tenant_id=$1 AND state IN ('running','reconciling','canceling')`, tenant, string(variant.state), pending); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("select exact open directory-work variant", err)
			}
			measureDirectorySCIMDeletionWork(t, ctx, tx, args, DirectorySyncSCIMDeletionDirectoryWork{Present: true, State: variant.state, BatchHeld: variant.held})
		}
		for field := range args {
			missing := slices.Clone(args)
			missing[field] = "work-plan-missing"
			measureDirectorySCIMDeletionWork(t, ctx, tx, missing, DirectorySyncSCIMDeletionDirectoryWork{})
		}
		if _, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET state='finished',pending_batch=NULL
 WHERE tenant_id=$1 AND state IN ('running','reconciling','canceling')`, tenant); err != nil {
			t.Fatal(err)
		}
		measureDirectorySCIMDeletionWork(t, ctx, tx, args, DirectorySyncSCIMDeletionDirectoryWork{})
	}
	t.Log("one incremental native SELECT per observation, at most one examined target; statement-only EXPLAIN ANALYZE plus three warm complete pgx Query/scan samples/case; no new index or schema. Excludes admission, SCIM rechecks, pool acquisition, cold I/O and concurrent load; not a production-latency or complete-owner benchmark")
}

func measureDirectorySCIMDeletionWork(t *testing.T, ctx context.Context, tx pgx.Tx, args []any, want DirectorySyncSCIMDeletionDirectoryWork) {
	t.Helper()
	var plans []struct {
		Plan      samlSubjectQueryPlan `json:"Plan"`
		Planning  float64              `json:"Planning Time"`
		Execution float64              `json:"Execution Time"`
	}
	var wire []byte
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+directorySCIMDeletionWorkSQL, args...).Scan(&wire); err != nil {
		t.Fatal("measure exact native directory-work SELECT", err)
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode directory-work plan", err)
	}
	lookups, examined := 0, float64(0)
	wantRows := float64(0)
	if want.Present {
		wantRows = 1
	}
	var inspect func(samlSubjectQueryPlan)
	inspect = func(node samlSubjectQueryPlan) {
		if node.Relation == "directory_sync_generations" {
			lookups++
			examined += (node.Rows + node.Filtered) * node.Loops
			if node.Index != "sso_directory_sync_one_open_generation" || node.Rows*node.Loops != wantRows {
				t.Fatal("directory work did not reuse the exact open-source partial index", node.NodeType, node.Index)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if lookups != 1 || examined > 1 {
		t.Fatal("directory-work lookup exceeded one examined row", lookups, examined)
	}
	var samples [3]time.Duration
	for sample := range samples {
		start := time.Now()
		rows, err := tx.Query(ctx, directorySCIMDeletionWorkSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := readDirectorySCIMDeletionWork(rows)
		samples[sample] = time.Since(start)
		if err != nil || observed.Present != want.Present || observed.State != want.State || observed.BatchHeld != want.BatchHeld || (observed.GenerationID != "") != want.Present {
			t.Fatal("measured native read changed the snapshot result", err)
		}
	}
	t.Logf("native string bindings=%v present=%t state=%s held=%t examined=%g plan=%s three complete warm query/scan samples=%v", args, want.Present, want.State, want.BatchHeld, examined, wire, samples)
}
