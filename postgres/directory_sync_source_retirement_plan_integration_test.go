//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestDirectorySyncSourceRetirementRepresentativePlans(t *testing.T) {
	f := newDirectoryRetirementFixture(t)
	if _, err := f.conn.Exec(f.ctx, "SET statement_timeout='15s'; SET lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := f.conn.Exec(f.ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 SELECT CASE WHEN n=0 THEN 'retirement-plan-dense' ELSE 'retirement-plan-sparse-'||n::text END,
 'retirement-plan-org','retirement-plan-provider',sha256(convert_to('retirement-plan-issuer','UTF8')),decode('01','hex'),1,1
 FROM generate_series(0,4000) n`); err != nil || tag.RowsAffected() != 4001 {
		t.Fatal("seed representative provider owners", err)
	}
	if _, err := f.conn.Exec(f.ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 VALUES('retirement-plan-dense','retirement-plan-org','retirement-plan-sibling',
 sha256(convert_to('retirement-plan-sibling-issuer','UTF8')),decode('01','hex'),1,1)`); err != nil {
		t.Fatal("seed same-tenant sibling provider", err)
	}
	if tag, err := f.conn.Exec(f.ctx, `INSERT INTO sso_providers.directory_sync_generations
 (tenant_id,organization_id,provider_id,connection_id,generation,generation_id,provider_version,mapping_version,mode,state,checkpoint,initial_checkpoint)
 SELECT CASE WHEN n<=16000 THEN 'retirement-plan-dense' ELSE 'retirement-plan-sparse-'||(n-16000)::text END,
 'retirement-plan-org','retirement-plan-provider','retirement-plan-active',CASE WHEN n<=16000 THEN n ELSE 1 END,
 rtrim(translate(encode(decode('03'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),1,1+n%9,'apply','finished',
 decode(repeat('01',32),'hex'),decode(repeat('01',32),'hex') FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed retained dense history and sparse source generations", err)
	}
	f.install(t)
	tx, err := f.conn.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
			t.Error("rollback source-retirement plan fixture", err)
		}
	})
	// Distinct namespace bytes and the injective 120-bit counter give each
	// cascade, command and generation its own nonzero canonical 16-byte ID.
	if tag, err := tx.Exec(f.ctx, `INSERT INTO sso_providers.directory_sync_source_retirements
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT CASE WHEN n<=16000 THEN 'retirement-plan-dense' ELSE 'retirement-plan-sparse-'||(n-16000)::text END,
 'retirement-plan-org','retirement-plan-provider',CASE WHEN n<=16000 THEN 'retirement-plan-retired-'||n::text ELSE 'retirement-plan-active' END,
 rtrim(translate(encode(decode('01'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),1,
 rtrim(translate(encode(decode('02'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 decode(repeat('04',256),'hex'),7,'2026-11-30T00:00:00Z'::timestamptz FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed independently unique dense and sparse retirement proofs", err)
	}
	if _, err := tx.Exec(f.ctx, `ANALYZE sso_providers.providers;
 ANALYZE sso_providers.directory_sync_generations;
 ANALYZE sso_providers.directory_sync_source_retirements;
 SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal("analyze exact source-owned tables", err)
	}
	var engine, columns, indexes string
	var owners, history, total, dense, sparse int
	if err := tx.QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT count(*) FROM sso_providers.providers),(SELECT count(*) FROM sso_providers.directory_sync_generations),
 count(*),count(*) FILTER(WHERE tenant_id='retirement-plan-dense'),count(*) FILTER(WHERE tenant_id='retirement-plan-sparse-4000'),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE a.attrelid IN
 ('sso_providers.providers'::regclass,'sso_providers.directory_sync_source_retirements'::regclass)
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index WHERE indrelid IN
 ('sso_providers.providers'::regclass,'sso_providers.directory_sync_generations'::regclass,
 'sso_providers.directory_sync_source_retirements'::regclass) AND indisvalid AND indisready)
 FROM sso_providers.directory_sync_source_retirements`).Scan(&engine, &owners, &history, &total, &dense, &sparse, &columns, &indexes); err != nil ||
		owners != 4006 || history != 20000 || total != 20000 || dense != 16000 || sparse != 1 {
		t.Fatal("inspect representative source-retirement context", err)
	}
	t.Logf("PostgreSQL=%s owners=%d retained-generations=%d retirements=%d dense-owner-retirements=%d sparse-owner-retirements=%d; 4000 sparse owners; columns=%s usable-indexes=%s; normal planner, analyzed statistics, warm serial isolated database, no concurrent writer", engine, owners, history, total, dense, sparse, columns, indexes)

	const providerProbe = `SELECT 1 FROM sso_providers.providers
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 FOR SHARE`
	const retirementProbe = `SELECT FROM sso_providers.directory_sync_source_retirements
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`
	for _, probe := range []struct {
		name, sql, relation, index string
		args                       []any
		want                       int
	}{
		{"dense provider hit", providerProbe, "providers", "providers_pkey", []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-provider"}, 1},
		{"sparse provider hit", providerProbe, "providers", "providers_pkey", []any{"retirement-plan-sparse-4000", "retirement-plan-org", "retirement-plan-provider"}, 1},
		{"provider miss", providerProbe, "providers", "providers_pkey", []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-missing"}, 0},
		{"dense retirement hit", retirementProbe, "directory_sync_source_retirements", "directory_sync_source_retirements_pkey", []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-provider", "retirement-plan-retired-16000"}, 1},
		{"sparse retirement hit", retirementProbe, "directory_sync_source_retirements", "directory_sync_source_retirements_pkey", []any{"retirement-plan-sparse-4000", "retirement-plan-org", "retirement-plan-provider", "retirement-plan-active"}, 1},
		{"retirement miss", retirementProbe, "directory_sync_source_retirements", "directory_sync_source_retirements_pkey", []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-provider", "retirement-plan-active"}, 0},
		{"sibling provider miss", retirementProbe, "directory_sync_source_retirements", "directory_sync_source_retirements_pkey", []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-sibling", "retirement-plan-retired-16000"}, 0},
	} {
		for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
			description, err := tx.Conn().Prepare(f.ctx, "", prefix+probe.sql)
			if err != nil || description == nil || !slices.Equal(description.ParamOIDs, slices.Repeat([]uint32{pgtype.TextOID}, len(probe.args))) {
				t.Fatal("probe does not use native text-key bindings", probe.name, err)
			}
		}
		var wire []byte
		if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+probe.sql, probe.args...).Scan(&wire); err != nil {
			t.Fatal("explain exact admission guard probe", probe.name, err)
		}
		var plans []struct {
			Plan      directoryRetirementLookupPlan `json:"Plan"`
			Planning  float64                       `json:"Planning Time"`
			Execution float64                       `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatalf("decode source-retirement lookup plan: case=%s err=%v plan=%s", probe.name, err, wire)
		}
		reject := func(reason string) {
			t.Helper()
			t.Fatalf("%s: case=%s plan=%s", reason, probe.name, wire)
		}
		// Retirement and dense-provider probes retain full-key index predicates.
		// Sparse providers may use the existing tenant/organization index only
		// when measured row and buffer work proves that alternative bounded.
		keys := []string{"tenant_id", "organization_id", "provider_id", "connection_id"}
		literals, parameters := make([]string, len(probe.args)), make([]string, len(probe.args))
		for n, arg := range probe.args {
			value := strings.ReplaceAll(arg.(string), "'", "''")
			literals[n] = "(" + keys[n] + " = '" + value + "'::text)"
			parameters[n] = "(" + keys[n] + " = $" + strconv.Itoa(n+1) + ")"
		}
		exactPredicate := func(condition string) bool {
			return condition == "("+strings.Join(literals, " AND ")+")" ||
				condition == "("+strings.Join(parameters, " AND ")+")"
		}
		providerPrefixPredicate := func(condition string) bool {
			return condition == "("+strings.Join(literals[:2], " AND ")+")" ||
				condition == "("+strings.Join(parameters[:2], " AND ")+")"
		}
		allowProviderPrefix := probe.relation == "providers" && probe.name != "dense provider hit"
		rowBound := float64(1)
		lookups, examined := 0, float64(0)
		var inspect func(directoryRetirementLookupPlan)
		inspect = func(node directoryRetirementLookupPlan) {
			if node.Relation == probe.relation {
				lookups++
				examined += (node.Rows + node.Filtered + node.RecheckRemoved) * node.Loops
				if node.Loops != 1 || node.Rows != float64(probe.want) || node.RecheckRemoved != 0 {
					reject("guard lookup exceeded its exact row/loop bound")
				}
				switch node.NodeType {
				case "Index Scan", "Index Only Scan":
					const providerIssuerIndex = "providers_tenant_id_organization_id_issuer_digest_key"
					if allowProviderPrefix && node.NodeType == "Index Scan" && node.Index == providerIssuerIndex {
						providerFilter := node.Filter == literals[2] || node.Filter == parameters[2]
						indexedProvider := exactPredicate(node.IndexCondition) && node.Filter == ""
						filteredProvider := providerPrefixPredicate(node.IndexCondition) && providerFilter
						if (!indexedProvider && !filteredProvider) || len(node.Plans) != 0 || node.Rows+node.Filtered > 2 {
							reject("provider alternative lacks exact tenant/organization/provider selection within two examined rows")
						}
						// The captured sparse plan uses three shared accesses. Eight
						// allows the same shallow B-tree plus at most two heap rows,
						// not table-sized work or a wall-clock performance threshold.
						if node.SharedHit == nil || node.SharedRead == nil || *node.SharedHit < 0 || *node.SharedRead < 0 ||
							*node.SharedHit+*node.SharedRead > 8 {
							reject("provider alternative exceeded its bounded index/heap buffer accesses")
						}
						rowBound = 2
					} else if node.Index != probe.index || !exactPredicate(node.IndexCondition) || node.Filtered != 0 {
						reject("guard did not use the full exact primary-key predicate")
					}
				case "Bitmap Heap Scan":
					if len(node.Plans) != 1 || !exactPredicate(node.RecheckCondition) || node.Filtered != 0 {
						reject("bitmap heap lookup lacks one full exact-key index child")
					}
					index := node.Plans[0]
					if index.NodeType != "Bitmap Index Scan" || index.Index != probe.index || len(index.Plans) != 0 ||
						!exactPredicate(index.IndexCondition) || index.Loops != 1 || index.Rows != float64(probe.want) {
						reject("bitmap child did not perform one exact named composite-index lookup")
					}
					if node.ExactHeapBlocks == nil || node.LossyHeapBlocks == nil ||
						*node.LossyHeapBlocks != 0 || *node.ExactHeapBlocks < 0 || *node.ExactHeapBlocks > probe.want {
						reject("bitmap lookup lacks a proved zero-lossy, at-most-one heap-block bound")
					}
				default:
					reject("guard did not use a bounded primary-key access path")
				}
			}
			for _, child := range node.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		if lookups != 1 || examined > rowBound {
			reject("guard probe did not perform exactly one bounded source lookup")
		}
		var samples [3]time.Duration
		for sample := range samples {
			start := time.Now()
			rows, err := tx.Query(f.ctx, probe.sql, probe.args...)
			if err != nil {
				t.Fatal(err)
			}
			observed := 0
			for rows.Next() {
				observed++
			}
			rows.Close()
			samples[sample] = time.Since(start)
			if rows.Err() != nil || observed != probe.want {
				t.Fatal("measured exact probe returned the wrong presence", probe.name, observed, rows.Err())
			}
		}
		t.Logf("probe=%s SQL=%s Go string bindings=%v examined=%g plan=%s three complete warm query samples=%v", probe.name, probe.sql, probe.args, examined, wire, samples)
	}

	for _, sample := range []struct {
		name, tenant, provider, connection, code, constraint string
	}{
		{"dense retired source", "retirement-plan-dense", "retirement-plan-provider", "retirement-plan-retired-16000", "23514", "sso_directory_sync_source_retirement_guard"},
		{"dense missing retirement", "retirement-plan-dense", "retirement-plan-provider", "retirement-plan-active", "", ""},
		{"sparse retired source", "retirement-plan-sparse-4000", "retirement-plan-provider", "retirement-plan-active", "23514", "sso_directory_sync_source_retirement_guard"},
		{"sibling provider", "retirement-plan-dense", "retirement-plan-sibling", "retirement-plan-retired-16000", "", ""},
		{"missing provider", "retirement-plan-dense", "retirement-plan-missing", "retirement-plan-active", "23503", "sso_directory_sync_source_retirement_provider"},
	} {
		checkpoint := make([]byte, 32)
		checkpoint[0] = 1
		args := []any{sample.tenant, "retirement-plan-org", sample.provider, sample.connection,
			directoryRetirementID(t), "1", "1", "apply", checkpoint}
		measureDirectoryRetirementInsert(t, f.ctx, tx, sample.name, args, sample.code, sample.constraint)
	}
	measureDirectoryRetirementFinalizer(t, f.ctx, tx)
	var remaining int
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.directory_sync_generations`).Scan(&remaining); err != nil || remaining != history {
		t.Fatal("rollback-only statement measurement changed generation history", remaining, err)
	}
	t.Log("new guard adds one indexed provider FOR SHARE and one exact retirement probe per admitted row; no predecessor query or invented baseline. Successful exact native INSERT plans include the real trigger; rejected INSERT samples report client elapsed only because EXPLAIN ANALYZE cannot return JSON after a trigger error. No wall-time threshold; excludes pool acquisition, commit, admission/audit collaborators, cold I/O and concurrent load, and does not establish production latency")
}

func measureDirectoryRetirementFinalizer(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	if _, err := tx.Exec(ctx, "SAVEPOINT directory_retirement_finalizer_fixture"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT directory_retirement_finalizer_fixture; RELEASE SAVEPOINT directory_retirement_finalizer_fixture"); err != nil {
			t.Error("restore bounded finalizer measurement fixture", err)
		}
	}()
	codecs := pgtype.NewMap()
	run := func(sql string, args []any) *pgconn.Result {
		t.Helper()
		values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
		for n, arg := range args {
			formats[n] = pgtype.BinaryFormatCode
			switch arg.(type) {
			case string:
				oids[n] = pgtype.TextOID
			case []byte:
				oids[n] = pgtype.ByteaOID
			case int64:
				oids[n] = pgtype.Int8OID
			case time.Time:
				oids[n] = pgtype.TimestamptzOID
			default:
				t.Fatalf("unexpected finalizer Work binding %T", arg)
			}
			var err error
			values[n], err = codecs.Encode(oids[n], formats[n], arg, nil)
			if err != nil {
				t.Fatal("encode native finalizer binding", n, err)
			}
		}
		result := tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil).Read()
		if result.Err != nil {
			t.Fatal("execute exact native finalizer SQL", sql, result.Err)
		}
		return result
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x17, 0x43, 0xa1})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	cascade, command := directoryRetirementID(t), directoryRetirementID(t)
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: identity.CascadeID(cascade), Generation: 1, ConsumerID: "sso", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: strings.Repeat("ab", 32), EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro(),
	}, key)
	if err != nil {
		t.Fatal("seal representative finalizer proof", err)
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	proofArgs := []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-provider", "retirement-finalizer-proof", cascade, "1"}
	insertArgs := append(slices.Clone(proofArgs), command, wire, int64(7), at)
	for _, conflict := range []bool{false, true} {
		if conflict && run(directoryAckInsertRetirementSQL, insertArgs).CommandTag.RowsAffected() != 1 {
			t.Fatal("establish signed proof for bounded conflict/proof measurements")
		}
		if _, err := tx.Exec(ctx, "SAVEPOINT directory_retirement_finalizer_insert"); err != nil {
			t.Fatal(err)
		}
		plan := run("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+directoryAckInsertRetirementSQL, insertArgs)
		var plans []struct {
			Plan struct {
				NodeType   string `json:"Node Type"`
				Inserted   int    `json:"Tuples Inserted"`
				Conflicted int    `json:"Conflicting Tuples"`
			} `json:"Plan"`
		}
		if len(plan.Rows) != 1 || len(plan.Rows[0]) != 1 || json.Unmarshal(plan.Rows[0][0], &plans) != nil || len(plans) != 1 ||
			plans[0].Plan.NodeType != "ModifyTable" || plans[0].Plan.Inserted+plans[0].Plan.Conflicted != 1 || (plans[0].Plan.Conflicted == 1) != conflict {
			t.Fatalf("finalizer INSERT did not attempt one bounded proof row: conflict=%t result=%+v", conflict, plan)
		}
		t.Logf("finalizer INSERT SQL=%s native bindings=[string string string string string string string []byte int64 time.Time] conflict=%t plan=%s", directoryAckInsertRetirementSQL, conflict, plan.Rows[0][0])
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT directory_retirement_finalizer_insert; RELEASE SAVEPOINT directory_retirement_finalizer_insert"); err != nil {
			t.Fatal(err)
		}
		var samples [3]time.Duration
		for sample := range samples {
			if _, err := tx.Exec(ctx, "SAVEPOINT directory_retirement_finalizer_insert"); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			result := run(directoryAckInsertRetirementSQL, insertArgs)
			samples[sample] = time.Since(start)
			want := int64(1)
			if conflict {
				want = 0
			}
			if result.CommandTag.RowsAffected() != want {
				t.Fatal("finalizer INSERT returned the wrong success/conflict count", conflict, result.CommandTag.RowsAffected())
			}
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT directory_retirement_finalizer_insert; RELEASE SAVEPOINT directory_retirement_finalizer_insert"); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("finalizer INSERT conflict=%t three rollback-only complete native statement samples=%v", conflict, samples)
	}
	type finalizerProbe struct {
		name, sql, table string
		args             []any
		flag, want       bool
	}
	measure := func(probe finalizerProbe) {
		t.Helper()
		result := run("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+probe.sql, probe.args)
		if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
			t.Fatal("finalizer read returned no actual plan", probe.name)
		}
		planWire := result.Rows[0][0]
		var plans []struct {
			Plan directoryRetirementLookupPlan `json:"Plan"`
		}
		if err := json.Unmarshal(planWire, &plans); err != nil || len(plans) != 1 {
			t.Fatalf("decode finalizer read plan: case=%s err=%v plan=%s", probe.name, err, planWire)
		}
		keys := []string{"tenant_id", "organization_id", "provider_id", "connection_id", "cascade_id", "generation"}
		bound, lookups, examined := float64(1), 0, float64(0)
		if probe.table == "providers" {
			bound = 2
		}
		var inspect func(directoryRetirementLookupPlan)
		inspect = func(node directoryRetirementLookupPlan) {
			if node.Relation == probe.table {
				lookups++
				examined += (node.Rows + node.Filtered + node.RecheckRemoved) * node.Loops
				index, condition := node.Index, node.IndexCondition+" "+node.Filter
				if node.NodeType == "Bitmap Heap Scan" && len(node.Plans) == 1 && node.Plans[0].NodeType == "Bitmap Index Scan" {
					child := node.Plans[0]
					index, condition = child.Index, child.IndexCondition+" "+node.Filter
					if child.Loops != 1 || child.Rows > bound || node.ExactHeapBlocks == nil || node.LossyHeapBlocks == nil ||
						*node.ExactHeapBlocks < 0 || *node.ExactHeapBlocks > int(bound) || *node.LossyHeapBlocks != 0 {
						t.Fatalf("unbounded finalizer bitmap lookup: case=%s plan=%s", probe.name, planWire)
					}
				} else if node.NodeType != "Index Scan" && node.NodeType != "Index Only Scan" {
					t.Fatalf("uncontrolled finalizer table scan: case=%s plan=%s", probe.name, planWire)
				}
				indexes := []string{"directory_sync_source_retirements_pkey", "directory_sync_source_retirements_cascade_id_generation_key"}
				if probe.table == "providers" {
					indexes = []string{"providers_pkey", "providers_tenant_id_organization_id_issuer_digest_key"}
				}
				if probe.table == "directory_sync_generations" {
					indexes = []string{"sso_directory_sync_one_open_generation"}
				}
				if !slices.Contains(indexes, index) || node.Loops != 1 || examined > bound || node.SharedHit == nil || node.SharedRead == nil ||
					*node.SharedHit < 0 || *node.SharedRead < 0 || *node.SharedHit+*node.SharedRead > 8 {
					t.Fatalf("finalizer lookup exceeded named-index row/buffer bound: case=%s plan=%s", probe.name, planWire)
				}
				condition = strings.Join(strings.Fields(strings.NewReplacer("(", " ", ")", " ", "::text", "", "::numeric", "").Replace(condition)), " ")
				for n, arg := range probe.args {
					literal := keys[n] + " = '" + strings.ReplaceAll(arg.(string), "'", "''") + "'"
					parameter := keys[n] + " = $" + strconv.Itoa(n+1)
					if !strings.Contains(" "+condition+" ", " "+literal+" ") && !strings.Contains(" "+condition+" ", " "+parameter+" ") &&
						!(keys[n] == "generation" && strings.Contains(" "+condition+" ", " generation = "+arg.(string)+" ")) {
						t.Fatalf("finalizer plan lost an exact bound predicate: case=%s key=%s plan=%s", probe.name, keys[n], planWire)
					}
				}
			}
			for _, child := range node.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		if lookups != 1 || examined > bound {
			t.Fatalf("finalizer plan did not prove one bounded lookup: case=%s plan=%s", probe.name, planWire)
		}
		var samples [3]time.Duration
		for sample := range samples {
			start := time.Now()
			observed := run(probe.sql, probe.args)
			samples[sample] = time.Since(start)
			if probe.flag {
				if len(observed.Rows) != 1 || len(observed.Rows[0]) != 1 || (string(observed.Rows[0][0]) == "t") != probe.want {
					t.Fatal("measured finalizer flag changed the expected result", probe.name)
				}
			} else {
				if (len(observed.Rows) == 1) != probe.want || len(observed.Rows) > 1 {
					t.Fatal("measured finalizer proof presence mismatch", probe.name)
				}
				if probe.want {
					var stored []byte
					var observedAt time.Time
					if len(observed.Rows[0]) != 4 || string(observed.Rows[0][0]) != command || string(observed.Rows[0][2]) != "7" ||
						codecs.Scan(pgtype.ByteaOID, pgtype.TextFormatCode, observed.Rows[0][1], &stored) != nil || !bytes.Equal(stored, wire) ||
						codecs.Scan(pgtype.TimestamptzOID, pgtype.TextFormatCode, observed.Rows[0][3], &observedAt) != nil || !observedAt.Equal(at) {
						t.Fatal("measured proof lost its exact signed row", probe.name)
					}
				}
			}
		}
		t.Logf("finalizer case=%s SQL=%s native string bindings=%v examined=%g plan=%s three complete native read samples=%v", probe.name, probe.sql, probe.args, examined, planWire, samples)
	}
	measure(finalizerProbe{name: "provider owner lock", sql: directoryRetirementLockProviderSQL, table: "providers", args: proofArgs[:3], flag: true, want: true})
	openArgs := []any{"retirement-plan-dense", "retirement-plan-org", "retirement-plan-provider", "retirement-plan-active"}
	measure(finalizerProbe{name: "no open work across retained versions", sql: directoryRetirementHasOpenWorkSQL, table: "directory_sync_generations", args: openArgs, flag: true})
	openID := directoryRetirementID(t)
	if _, err := tx.Exec(ctx, directoryRetirementGenerationInsertSQL, append(slices.Clone(openArgs), "16001", openID, "running")...); err != nil {
		t.Fatal("seed one open generation over the retained version history", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET provider_version=77,mapping_version=91 WHERE generation_id=$1`, openID); err != nil {
		t.Fatal(err)
	}
	measure(finalizerProbe{name: "open work at a different provider and mapping version", sql: directoryRetirementHasOpenWorkSQL, table: "directory_sync_generations", args: openArgs, flag: true, want: true})
	measure(finalizerProbe{name: "exact signed proof", sql: directoryRetirementProofSQL, table: "directory_sync_source_retirements", args: proofArgs, want: true})
	missing := slices.Clone(proofArgs)
	missing[3] = "retirement-finalizer-missing"
	measure(finalizerProbe{name: "proof source mismatch", sql: directoryRetirementProofSQL, table: "directory_sync_source_retirements", args: missing})
	t.Log("finalizer evidence covers the four exact native queries in the populated fixture only; all mutation samples and added probe rows are rolled back. Normal Work-shaped binary binding OIDs, warm serial execution, no cold I/O, concurrency, commit, signing latency or whole-command latency claim")
}

// Keep the bitmap-specific evidence local to this oracle; the shared plan
// shape does not retain index predicates or exact/lossy heap-block counts.
type directoryRetirementLookupPlan struct {
	NodeType         string                          `json:"Node Type"`
	Relation         string                          `json:"Relation Name"`
	Index            string                          `json:"Index Name"`
	IndexCondition   string                          `json:"Index Cond"`
	RecheckCondition string                          `json:"Recheck Cond"`
	Filter           string                          `json:"Filter"`
	Rows             float64                         `json:"Actual Rows"`
	Loops            float64                         `json:"Actual Loops"`
	Filtered         float64                         `json:"Rows Removed by Filter"`
	RecheckRemoved   float64                         `json:"Rows Removed by Index Recheck"`
	ExactHeapBlocks  *int                            `json:"Exact Heap Blocks"`
	LossyHeapBlocks  *int                            `json:"Lossy Heap Blocks"`
	SharedHit        *int                            `json:"Shared Hit Blocks"`
	SharedRead       *int                            `json:"Shared Read Blocks"`
	Plans            []directoryRetirementLookupPlan `json:"Plans"`
}

func measureDirectoryRetirementInsert(t *testing.T, ctx context.Context, tx pgx.Tx, name string, args []any, code, constraint string) {
	t.Helper()
	// Identity Work binds strings as text and bytes as bytea in binary format,
	// rather than adopting numeric parameter OIDs inferred from SQL casts.
	codecs := pgtype.NewMap()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	for n, arg := range args {
		oids[n], formats[n] = pgtype.TextOID, pgtype.BinaryFormatCode
		if _, ok := arg.([]byte); ok {
			oids[n] = pgtype.ByteaOID
		}
		var err error
		values[n], err = codecs.Encode(oids[n], formats[n], arg, nil)
		if err != nil {
			t.Fatal("encode production-shaped source admission binding", n, err)
		}
	}
	if code == "" {
		if _, err := tx.Exec(ctx, "SAVEPOINT directory_retirement_insert_sample"); err != nil {
			t.Fatal(err)
		}
		result := tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+directoryStartInsertSQL, values, oids, formats, nil).Read()
		if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
			t.Fatal("explain production-shaped source admission", name, result.Err)
		}
		var plans []struct {
			Plan      samlSubjectQueryPlan `json:"Plan"`
			Execution float64              `json:"Execution Time"`
			Triggers  []struct {
				Name  string  `json:"Trigger Name"`
				Calls int     `json:"Calls"`
				Time  float64 `json:"Time"`
			} `json:"Triggers"`
		}
		if err := json.Unmarshal(result.Rows[0][0], &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode production-shaped insertion plan", err)
		}
		guardCalls := 0
		for _, trigger := range plans[0].Triggers {
			if trigger.Name == "sso_directory_sync_source_retirement_guard" {
				guardCalls += trigger.Calls
			}
		}
		if guardCalls != 1 {
			t.Fatal("production INSERT did not execute the installed admission guard once", name, guardCalls)
		}
		historyLookups := 0
		var inspect func(samlSubjectQueryPlan)
		inspect = func(node samlSubjectQueryPlan) {
			if node.Relation == "directory_sync_generations" && node.NodeType != "ModifyTable" {
				historyLookups++
				if node.Index != "directory_sync_generations_pkey" || node.Loops != 1 || node.Rows+node.Filtered > 1 {
					t.Fatalf("production insertion scanned retained source history: case=%s plan=%s", name, result.Rows[0][0])
				}
			}
			for _, child := range node.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		// PostgreSQL may inline latest.number separately in the candidate
		// target and overflow predicate. Both must remain bounded point probes.
		if historyLookups < 1 || historyLookups > 2 {
			t.Fatalf("production insertion exceeded bounded latest-generation lookups: case=%s count=%d plan=%s", name, historyLookups, result.Rows[0][0])
		}
		t.Logf("production INSERT=%s case=%s Go bindings=[string string string string string string string string []byte] OIDs=%v plan=%s", directoryStartInsertSQL, name, oids, result.Rows[0][0])
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT directory_retirement_insert_sample; RELEASE SAVEPOINT directory_retirement_insert_sample"); err != nil {
			t.Fatal(err)
		}
	}
	var samples [3]time.Duration
	for sample := range samples {
		if _, err := tx.Exec(ctx, "SAVEPOINT directory_retirement_insert_sample"); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		result := tx.Conn().PgConn().ExecParams(ctx, directoryStartInsertSQL, values, oids, formats, nil).Read()
		samples[sample] = time.Since(start)
		if code != "" {
			requireDirectoryRetirementError(t, result.Err, code, constraint)
		} else if result.Err != nil || result.CommandTag.RowsAffected() != 1 {
			t.Fatal("production-shaped admission did not insert exactly one generation", name, result.Err)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT directory_retirement_insert_sample; RELEASE SAVEPOINT directory_retirement_insert_sample"); err != nil {
			t.Fatal("restore rollback-only source admission sample", err)
		}
	}
	t.Logf("production-shaped INSERT case=%s SQLSTATE=%q three warm full statement/error client elapsed samples=%v; each sample rolled back, no commit", name, code, samples)
}
