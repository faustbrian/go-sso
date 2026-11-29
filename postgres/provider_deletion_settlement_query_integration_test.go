//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// This keeps the existing 20,000-owner/180,000-consumer corpus and native Work
// binding profile. It measures incremental owner SQL, not proof verification,
// protected admission, the full settlement command, commit or contention.
func TestNativeProviderDeletionSettlementQueryScale(t *testing.T) {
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
			t.Error("rollback terminal settlement query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, ProviderMigrationSource{Version: 320},
		ProviderUpdateMigrationSource{Version: 321}, ProviderCredentialsMigrationSource{Version: 322},
		ProviderEnableMigrationSource{Version: 323}, ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		LoginTransactionMigrationSource{Version: 340},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411}, ProviderDeletionAdmissionMigrationSource{Version: 412},
		ProviderDeletionSessionSettlementMigrationSource{Version: 440},
		ProviderDeletionSessionCacheProgressMigrationSource{Version: 441},
		ProviderDeletionSessionConsumerMigrationSource{Version: 413, ValidationVersion: 414},
		ProviderDeletionSessionCacheConsumerMigrationSource{Version: 415, ValidationVersion: 416},
		ProviderDeletionAuditConsumerMigrationSource{Version: 417, ValidationVersion: 418},
		ProviderDeletionOrganizationConsumerMigrationSource{Version: 419, ValidationVersion: 420},
		ProviderDeletionAuthorizationConsumerMigrationSource{Version: 421, ValidationVersion: 422},
		ProviderDeletionSCIMConsumerMigrationSource{Version: 423, ValidationVersion: 424},
		ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 425, ValidationVersion: 426},
		ProviderDeletionSSOConsumerMigrationSource{Version: 427, ValidationVersion: 428},
		ProviderDeletionAuthorizationCacheConsumerMigrationSource{Version: 429, ValidationVersion: 430},
		ProviderDeletionSettlementMigrationSource{Version: 431, ValidationVersion: 432},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load actual terminal settlement schema", err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install actual terminal settlement schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "settlement-cost-hot", "settlement-cost-provider"
	for _, statement := range []string{
		`INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,protocol,deletion_cascade_id)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'settlement-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'settlement-cost-provider',sha256(convert_to('settlement-cost-issuer-'||n::text,'UTF8')),
 decode('01','hex'),1,1,3,decode('01','hex'),1,'oidc',
 substring(sha256(convert_to('settlement-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16)
 FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT translate(rtrim(encode(substring(sha256(convert_to('settlement-cost-original-'||n::text,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_'),
 CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'settlement-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'settlement-cost-provider',decode('01','hex'),sha256(convert_to('settlement-cost-effect-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('settlement-cost-checkpoint-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider-deletion.session-cache-checkpoint',sha256(convert_to('settlement-cost-claim-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT substring(sha256(convert_to('settlement-cost-checkpoint-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider-deletion.session-cache-checkpoint','committed',1,1,decode(repeat('31',16),'hex'),
 statement_timestamp()+interval '1 second',statement_timestamp(),statement_timestamp(),statement_timestamp(),
 1,'committed',decode('01','hex'),statement_timestamp() FROM generate_series(1,20000) n`,
	} {
		if tag, err := tx.Exec(ctx, statement, tenant); err != nil || tag.RowsAffected() != 20000 {
			t.Fatal("seed established dense/sparse provider and original-effect distribution", err)
		}
	}
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('settlement-cost-retirement-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider-deletion.retire-oidc-credential',
 sha256(convert_to('settlement-cost-claim-retirement-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan)
 SELECT substring(sha256(convert_to('settlement-cost-retirement-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider-deletion.retire-oidc-credential','committed',1,1,decode(repeat('32',16),'hex'),
 statement_timestamp()+interval '1 second',statement_timestamp(),statement_timestamp(),statement_timestamp(),
 1,'committed',decode('01','hex'),statement_timestamp(),decode('01','hex')
 FROM generate_series(1,20000) n`,
	} {
		if tag, err := tx.Exec(ctx, statement, tenant); err != nil || tag.RowsAffected() != 20000 {
			t.Fatal("seed constrained retirement journal lineage at scale", err)
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.credentials
 (tenant_id,organization_id,provider_id,generation,provider_version,envelope,credential_context)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'settlement-cost-cold-'||(1+(n-16001)%100)::text END,
 'settlement-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'settlement-cost-provider',1,2,decode('01','hex'),decode('01','hex') FROM generate_series(1,20000) n`, tenant); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed representative installed custody", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,trigger_event_id,
 trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('settlement-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 translate(rtrim(encode(substring(sha256(convert_to('settlement-cost-original-'||n::text,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_'),
 'identity-lifecycle-consumers-v1',3,2,encode(sha256(convert_to('settlement-cost-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp()-CASE WHEN n=1 THEN interval '2 days' ELSE interval '0' END,
 statement_timestamp()+CASE WHEN n=1 THEN interval '-1 day' ELSE interval '1 day' END,
 false,1,'pending' FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed pending original terminal settlement sources", err)
	}
	fingerprint := sha256.Sum256([]byte("settlement-cost-contract-v1"))
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT c.cascade_id,c.generation,u.id,1,$1,'pending' FROM sso_providers.provider_deletion_cascades c
 CROSS JOIN unnest($2::text[]) u(id)`, fingerprint[:], providerDeletionConsumers[:]); err != nil || tag.RowsAffected() != 180000 {
		t.Fatal("seed complete nine-consumer terminal manifests", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_session_cache_progress
 (cascade_id,generation,projection_digest,session_ack_digest,revision,after_issuance,invalidated_count,exhausted,last_command_id)
 SELECT substring(sha256(convert_to('settlement-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 $1,$1,1,NULL,0,true,substring(sha256(convert_to('settlement-cost-checkpoint-'||n::text,'UTF8')) FROM 1 FOR 16)
 FROM generate_series(1,20000) n`, fingerprint[:]); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed exact empty exhausted cache checkpoints at representative scale", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.credentials;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.provider_deletion_consumers;
 ANALYZE sso_providers.provider_deletion_session_cache_progress; ANALYZE identity.commands;
 SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var providers, dense, sparse, cascades, consumers int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id=$1),
 count(*) FILTER(WHERE tenant_id='settlement-cost-cold-1'),
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)))
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE (n.nspname='sso_providers' OR n.nspname='identity' AND c.relname='commands') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready))
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' OR n.nspname='identity' AND c.relname='commands')
 FROM sso_providers.providers`, tenant).Scan(&engine, &providers, &dense, &sparse, &cascades, &consumers, &columns, &indexes); err != nil ||
		providers != 20000 || dense != 16000 || sparse != 40 || cascades != 20000 || consumers != 180000 {
		t.Fatal("inspect representative terminal settlement population", providers, dense, sparse, cascades, consumers, err)
	}
	t.Logf("PostgreSQL=%s; providers/effects/cascades/cache-checkpoints/installed-credentials=20000, committed-checkpoint/retirement-commands=20000 each, consumers=180000; dense tenant=16000, 100 sparse tenants x40; types=%s indexes=%s; normal planner, refreshed statistics, isolated warmed serial approximation, no competing load", engine, columns, indexes)
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "terminal-owner-guard", providerDeletionSettlementGuardSQL, true)
	for _, scope := range []struct {
		name, tenant, organization string
		number                     int
	}{
		{"dense", tenant, "settlement-cost-org-16000", 16000},
		{"sparse", "settlement-cost-cold-1", "settlement-cost-org-40", 19901},
	} {
		cascade := sha256.Sum256(fmt.Appendf(nil, "settlement-cost-cascade-%d", scope.number))
		original := sha256.Sum256(fmt.Appendf(nil, "settlement-cost-original-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "settlement-cost-event-%d", scope.number))
		terminal := sha256.Sum256(fmt.Appendf(nil, "settlement-cost-terminal-%d", scope.number))
		checkpoint := sha256.Sum256(fmt.Appendf(nil, "settlement-cost-checkpoint-%d", scope.number))
		retirement := sha256.Sum256(fmt.Appendf(nil, "settlement-cost-retirement-%d", scope.number))
		command := base64.RawURLEncoding.EncodeToString(original[:16])
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", "3"}
		var requested, deadline time.Time
		if err := tx.QueryRow(ctx, `SELECT requested_at,deadline FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1 AND generation=1`, cascade[:16]).Scan(&requested, &deadline); err != nil {
			t.Fatal(err)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/origin", lockProviderDeletionSettlementOriginSQL, args, true,
			[]any{[]byte{1}, command, fmt.Sprintf("%x", event), requested, deadline}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"tenant", 0, "absent"}, {"organization", 1, "absent"}, {"provider", 2, "absent"},
			{"cascade", 3, bytes.Repeat([]byte{0x71}, 16)}, {"generation", 4, "2"}, {"version", 5, "4"},
		} {
			miss := slices.Clone(args)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/origin/"+mismatch.name, lockProviderDeletionSettlementOriginSQL, miss, true, nil, 0)
		}
		wantConsumers := make([][]any, 0, 9)
		owners := slices.Clone(providerDeletionConsumers[:])
		slices.Sort(owners)
		wantProofs := make([][]any, 0, 7)
		for _, owner := range owners {
			wantConsumers = append(wantConsumers, []any{owner, int64(1), fingerprint[:], "pending", nil, nil, nil, nil})
			if owner != "identity/session" && owner != "audit" {
				wantProofs = append(wantProofs, []any{owner, "3", fmt.Sprintf("%x", event), "pending", nil, nil, nil, nil,
					int64(1), fingerprint[:], nil, nil, nil, nil, nil})
			}
		}
		measureProviderDeletionTerminalRows(t, ctx, tx, scope.name+"/nine-consumers", lockProviderDeletionSettlementConsumersSQL, []any{cascade[:16], "1"}, wantConsumers)
		measureProviderDeletionTerminalRows(t, ctx, tx, scope.name+"/nine-consumers/missing-generation", lockProviderDeletionSettlementConsumersSQL, []any{cascade[:16], "2"}, nil)
		proofArgs := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			command, fmt.Sprintf("%x", event), "3"}
		measureProviderDeletionTerminalRows(t, ctx, tx, scope.name+"/seven-signed-proof-owners", lockProviderDeletionSettlementSignedProofsSQL, proofArgs, wantProofs)
		missProof := slices.Clone(proofArgs)
		missProof[7] = fmt.Sprintf("%x", terminal)
		measureProviderDeletionTerminalRows(t, ctx, tx, scope.name+"/signed-proof/event-miss", lockProviderDeletionSettlementSignedProofsSQL, missProof, nil)
		if tag, err := tx.Exec(ctx, updateProviderDeletionSessionApplicationSQL,
			cascade[:16], "1", int64(1), fingerprint[:], terminal[:16], original[:16], fingerprint[:], requested); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("apply exact synthetic session reference for cache-lineage query", err)
		}
		cacheArgs := slices.Clone(args[:5])
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/session-cache-terminal", lockProviderDeletionSettlementSessionCacheSQL, cacheArgs, true,
			[]any{int64(1), fingerprint[:], fingerprint[:], fingerprint[:], checkpoint[:16], checkpoint[:16]}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"tenant", 0, "absent"}, {"organization", 1, "absent"}, {"provider", 2, "absent"},
			{"cascade", 3, bytes.Repeat([]byte{0x72}, 16)}, {"generation", 4, "2"},
		} {
			miss := slices.Clone(cacheArgs)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/session-cache-terminal/"+mismatch.name, lockProviderDeletionSettlementSessionCacheSQL, miss, true, nil, 0)
		}
		oidcArgs := append(slices.Clone(args[:5]), retirement[:16])
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/oidc-retirement/installed-custody", lockProviderDeletionSettlementOIDCRetirementSQL, oidcArgs, true, nil, 0)
		if tag, err := tx.Exec(ctx, `DELETE FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args[:3]...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("erase only exact synthetic custody for retired-lineage measurement", err)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/oidc-retirement/exact-lineage", lockProviderDeletionSettlementOIDCRetirementSQL, oidcArgs, true, []any{retirement[:16]}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"tenant", 0, "absent"}, {"organization", 1, "absent"}, {"provider", 2, "absent"},
			{"cascade", 3, bytes.Repeat([]byte{0x73}, 16)}, {"generation", 4, "2"},
			{"missing-retirement", 5, bytes.Repeat([]byte{0x74}, 16)}, {"wrong-command-purpose", 5, checkpoint[:16]},
		} {
			miss := slices.Clone(oidcArgs)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/oidc-retirement/"+mismatch.name, lockProviderDeletionSettlementOIDCRetirementSQL, miss, true, nil, 0)
		}
		update := []any{cascade[:16], "1", "3", terminal[:16], fmt.Sprintf("%x", terminal)}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/terminal-update", updateProviderDeletionTerminalReceiptSQL, update, true, nil, 1)
		missUpdate := slices.Clone(update)
		missUpdate[2] = "4"
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/terminal-update/version-miss", updateProviderDeletionTerminalReceiptSQL, missUpdate, true, nil, 0)
		if tag, err := tx.Exec(ctx, updateProviderDeletionTerminalReceiptSQL, update...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("retain measured terminal successor for exact receipt reads", err)
		}
		receipt := append(slices.Clone(args), terminal[:16], "4")
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/committed-receipt", selectProviderDeletionTerminalReceiptSQL, receipt, false, []any{fmt.Sprintf("%x", terminal)}, 1)
		checked := append(slices.Clone(receipt), fmt.Sprintf("%x", terminal))
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/commit-recheck", checkProviderDeletionTerminalReceiptSQL, checked, true, []any{fmt.Sprintf("%x", terminal)}, 1)
		checked[8] = fmt.Sprintf("%x", event)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/commit-recheck/event-miss", checkProviderDeletionTerminalReceiptSQL, checked, true, nil, 0)
	}
	expired := sha256.Sum256([]byte("settlement-cost-cascade-1"))
	failedTerminal := sha256.Sum256([]byte("settlement-cost-expired-terminal"))
	measureProviderDeletionSettlementStatement(t, ctx, tx, "expired-original-deadline", updateProviderDeletionTerminalReceiptSQL,
		[]any{expired[:16], "1", "3", failedTerminal[:16], fmt.Sprintf("%x", failedTerminal)}, true, nil, 0)
	t.Log("New terminal statements have no predecessor; pending proof rows measure owner lookup/projection only, not applied-proof payload or signature cost. Synthetic journal payloads follow the existing query corpus, not authenticated execution; OIDC lineage measures installed-custody refusal and exact erasure with 19998 unrelated retained credentials. Signed producer checkpoint verification is outside these incremental SQL measurements.")
}

// The scalar settlement helper deliberately caps work at one row. These two
// owner scans instead have a nine-row manifest bound, including filtered work.
func measureProviderDeletionTerminalRows(t *testing.T, ctx context.Context, tx pgx.Tx, name, statement string, args []any, want [][]any) {
	t.Helper()
	codecs := pgtype.NewMap()
	values := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
		formats[i] = pgtype.BinaryFormatCode
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case []byte:
			oids[i] = pgtype.ByteaOID
		default:
			t.Fatalf("unmeasured native terminal Work binding %T", arg)
		}
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			t.Fatal("encode native terminal Work binding", name, i, err)
		}
	}
	query := func(sql string) pgx.Rows {
		return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil))
	}
	wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement), pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("explain native bounded terminal owner scan", name, err)
	}
	var plans []struct{ Plan enforcementMutationQueryPlan }
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode terminal owner scan plan", name, err)
	}
	var inspect func(enforcementMutationQueryPlan)
	inspect = func(p enforcementMutationQueryPlan) {
		if p.Rows*p.Loops > 10 || p.Filtered*p.Loops > 10 || p.JoinFiltered*p.Loops > 10 || p.SharedHit+p.SharedRead > 512 || p.TempRead != 0 || p.TempWritten != 0 {
			t.Fatal("terminal owner scan exceeded one bounded manifest", name, p)
		}
		if p.Relation != "" && strings.Contains(p.Node, "Scan") && p.Index == "" && p.Node != "Bitmap Heap Scan" {
			t.Fatal("terminal owner scan lost indexed access", name, p)
		}
		for _, child := range p.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	t.Logf("query=%s SQL=%s Go-types=%v native-OIDs=%v formats=%v plan=%s", name, statement, types, oids, formats, wire)
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		started := time.Now()
		rows := query(statement)
		count := 0
		for rows.Next() {
			actual, err := rows.Values()
			if err != nil || count >= len(want) || !reflect.DeepEqual(actual, want[count]) {
				rows.Close()
				t.Fatal("terminal owner scan returned the wrong exact row", name, count, actual, err)
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil || count != len(want) {
			t.Fatal("terminal owner scan cardinality", name, count, len(want), err)
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s returned=%d; five warm executions after warmup min=%s median=%s max=%s; normal planner, isolated serial data; excludes EXPLAIN, setup, pool acquisition, proof verification, commit and contention", name, len(want), elapsed[0], elapsed[2], elapsed[4])
}
