//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The disposable database retains a committed deletion predecessor. Only the
// exact new storage statements are measured; public admission, claim absence,
// coordinator, audit/outbox and commit costs belong to native acceptance.
func TestNativeProviderDeletionSAMLIDPConfirmationRetirementQueryScale(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	conn := samlSubjectQueryDatabase(t, ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rollback := func(tx pgx.Tx) {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := tx.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
			t.Error("rollback confirmation cost fixture", err)
		}
	}
	t.Cleanup(func() { rollback(tx) })
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, ProviderMigrationSource{Version: 320},
		ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 323},
		ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411},
		ProviderDeletionAdmissionMigrationSource{Version: 412},
		SAMLIDPConfirmationMigrationSource{Version: 825},
		SAMLIDPConfirmationRetirementMigrationSource{Version: 826, ValidationVersion: 827},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load production confirmation retirement schema", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install production confirmation retirement schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "confirmation-cost-hot", "confirmation-cost-provider"
	for _, statement := range []string{
		`INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,protocol)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'confirmation-cost-cold-'||(1+(n-16001)%100)::text END,
 'confirmation-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'confirmation-cost-provider',sha256(convert_to('confirmation-cost-issuer-'||n::text,'UTF8')),
 decode('01','hex'),1,1,3,decode('01','hex'),1,'saml' FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'confirmation-cost-deletion-'||n::text,
 CASE WHEN n<=16000 THEN $1::text ELSE 'confirmation-cost-cold-'||(1+(n-16001)%100)::text END,
 'confirmation-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'confirmation-cost-provider',decode('01','hex'),sha256(convert_to('confirmation-cost-effect-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('confirmation-cost-pending-'||n::text),'hex'),
 CASE WHEN n<=16000 THEN $1::text ELSE 'confirmation-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.saml-idp-prepare',sha256(convert_to('confirmation-cost-claim-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands (command_id,tenant_id,purpose)
 SELECT decode(md5('confirmation-cost-pending-'||n::text),'hex'),
 CASE WHEN n<=16000 THEN $1::text ELSE 'confirmation-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.saml-idp-prepare' FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.saml_idp_confirmations
 (tenant_id,organization_id,provider_id,user_id,confirmation_id,binding_envelope,
 confirmation_key_version,browser_digest,form_digest,issued_at,expires_at)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'confirmation-cost-cold-'||(1+(n-16001)%100)::text END,
 CASE WHEN n<=16000 THEN 'confirmation-cost-org-16000' ELSE 'confirmation-cost-org-40' END,
 'confirmation-cost-provider','confirmation-cost-user-'||(n%200)::text,
 decode(md5('confirmation-cost-pending-'||n::text),'hex'),
 decode(repeat(encode(sha256(convert_to('confirmation-cost-envelope-'||n::text,'UTF8')),'hex'),64),'hex'),
 1,sha256(convert_to('confirmation-cost-browser-'||n::text,'UTF8')),
 sha256(convert_to('confirmation-cost-form-'||n::text,'UTF8')),
 statement_timestamp()-interval '1 minute',statement_timestamp()+interval '4 minutes'
 FROM generate_series(1,20000) n`,
	} {
		if tag, err := tx.Exec(ctx, statement, tenant); err != nil || tag.RowsAffected() != 20000 {
			t.Fatal("seed constrained skewed confirmation retirement history", err)
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
 trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('confirmation-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'confirmation-cost-deletion-'||n::text,'identity-lifecycle-consumers-v1',4,2,
 encode(sha256(convert_to('confirmation-cost-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending'
 FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed exact pending deletion effects", err)
	}
	type scope struct {
		name, tenant, organization string
		cascade, confirmation      int
	}
	scopes := []scope{
		{"dense", tenant, "confirmation-cost-org-16000", 16000, 16000},
		{"sparse", "confirmation-cost-cold-1", "confirmation-cost-org-40", 19901, 19901},
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "confirmation-cost-cascade-%d", scope.cascade))
		rows, _, _ := samlLogoutRelayQueryRows(t, ctx, tx, applyProviderDeletionSQL,
			[]any{scope.tenant, scope.organization, provider, "4", []byte{2}, "1", cascade[:16], "3", "saml", []byte{1}})
		var count int
		for rows.Next() {
			var hold bool
			var version string
			if err := rows.Scan(&hold, &version); err != nil || hold || version != "1" {
				t.Fatal("apply exact source-owned deletion predecessor", err)
			}
			count++
		}
		rows.Close()
		if err := rows.Err(); err != nil || count != 1 {
			t.Fatal("delete the exact selected provider", count, err)
		}
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.saml_idp_confirmations`); err != nil {
		t.Fatal("refresh fixture statistics", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit deletion before measuring retirement", err)
	}
	tx, err = conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, hot int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id=$1),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','saml_idp_confirmations')
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'valid',i.indisvalid) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','saml_idp_confirmations'))
 FROM sso_providers.saml_idp_confirmations`, tenant).Scan(&engine, &total, &hot, &columns, &indexes); err != nil || total != 20000 || hot != 16000 {
		t.Fatal("inspect confirmation retirement distribution", total, hot, err)
	}
	t.Logf("PostgreSQL=%s confirmations=%d hot-scope=%d; 100 cold scopes with 40 rows each; 20000 provider/effect/cascade owners; 2048-byte synthetic envelopes; real command FKs/triggers; column-types=%s indexes=%s; normal planner, refreshed statistics, isolated warmed data, no competing load", engine, total, hot, columns, indexes)
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "confirmation-cost-cascade-%d", scope.cascade))
		var pending []byte
		if err := tx.QueryRow(ctx, "SELECT decode(md5('confirmation-cost-pending-'||$1::int::text),'hex')", scope.confirmation).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		envelope := sha256.Sum256(fmt.Appendf(nil, "confirmation-cost-envelope-%d", scope.confirmation))
		original := sha256.Sum256(bytes.Repeat(envelope[:], 64))
		prepare := []any{scope.tenant, scope.organization, provider, cascade[:16], pending}
		write := append(slices.Clone(prepare), original[:], bytes.Repeat([]byte{0x72}, 16))
		for _, statement := range []struct {
			name, sql string
			args      []any
		}{
			{"prepare", prepareSAMLIDPConfirmationRetirementSQL, prepare},
			{"write", retireSAMLIDPConfirmationSQL, write},
		} {
			measureSAMLIDPConfirmationRetirement(t, ctx, tx, scope.name+"/"+statement.name, statement.sql, statement.args, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"confirmation-miss", 4, bytes.Repeat([]byte{0x73}, 16)},
				{"cascade-miss", 3, bytes.Repeat([]byte{0x74}, 16)},
			} {
				args := slices.Clone(statement.args)
				args[mismatch.index] = mismatch.value
				measureSAMLIDPConfirmationRetirement(t, ctx, tx, scope.name+"/"+statement.name+"/"+mismatch.name, statement.sql, args, 0)
			}
		}
		wrongDigest := slices.Clone(write)
		wrongDigest[5] = bytes.Repeat([]byte{0x75}, 32)
		measureSAMLIDPConfirmationRetirement(t, ctx, tx, scope.name+"/write/digest-miss", retireSAMLIDPConfirmationSQL, wrongDigest, 0)
	}
	var retained int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM sso_providers.saml_idp_confirmations WHERE retired_at IS NULL AND binding_envelope IS NOT NULL").Scan(&retained); err != nil || retained != total {
		t.Fatal("rollback-only measurements changed committed confirmation custody", retained, err)
	}
	t.Log("New statements have no predecessor; measurements establish incremental statement cost only, not full-command query count, protected admission, claim observation, coordinator/commit latency, contention or production latency")
}

func measureSAMLIDPConfirmationRetirement(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, want int64) {
	t.Helper()
	read := sql == prepareSAMLIDPConfirmationRetirementSQL
	query := func(statement string) (pgx.Rows, []uint32, []int16) {
		return samlLogoutRelayQueryRows(t, ctx, tx, statement, args)
	}
	if read {
		description, err := tx.Conn().Prepare(ctx, "", sql)
		if err != nil {
			t.Fatal("describe native confirmation preparation", err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
			t.Fatal("encode native confirmation preparation", err)
		}
		query = func(statement string) (pgx.Rows, []uint32, []int16) {
			rows := pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, statement, builder.ParamValues, description.ParamOIDs, builder.ParamFormats, nil))
			return rows, description.ParamOIDs, builder.ParamFormats
		}
	}
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		if _, err := tx.Exec(ctx, "SAVEPOINT confirmation_retirement_sample"); err != nil {
			t.Fatal(err)
		}
		rows, oids, formats := query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + sql)
		for i := range args {
			wantOID, wantFormat := uint32(pgtype.TextOID), int16(pgtype.BinaryFormatCode)
			if read {
				wantFormat = pgtype.TextFormatCode
			}
			if _, binary := args[i].([]byte); binary {
				wantOID, wantFormat = pgtype.ByteaOID, pgtype.BinaryFormatCode
			}
			if oids[i] != wantOID || formats[i] != wantFormat {
				rows.Close()
				t.Fatal("changed native confirmation binding profile", name, i, oids, formats)
			}
		}
		wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain exact confirmation retirement statement", name, err)
		}
		var plans []struct {
			Plan      enforcementMutationQueryPlan `json:"Plan"`
			Planning  float64                      `json:"Planning Time"`
			Execution float64                      `json:"Execution Time"`
			Triggers  json.RawMessage              `json:"Triggers,omitempty"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode confirmation retirement plan", err)
		}
		clear(wire)
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			bound := float64(1)
			if p.Node == "Bitmap Index Scan" && p.Index == "saml_idp_confirmations_pkey" {
				// Rolled-back updates can retain index-visible tuple versions;
				// the heap must still examine at most one logical confirmation.
				bound = 16
			}
			if p.Rows*p.Loops > bound || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
				t.Fatal("confirmation retirement exceeded bounded statement work", name, p)
			}
			if p.Relation != "" && strings.Contains(p.Node, "Scan") && p.Index == "" && p.Node != "Bitmap Heap Scan" {
				t.Fatal("confirmation retirement lost indexed relation access", name, p)
			}
			if p.Relation == "saml_idp_confirmations" && strings.Contains(p.Node, "Scan") {
				access := p
				if p.Node == "Bitmap Heap Scan" && len(p.Plans) == 1 {
					access = p.Plans[0]
				}
				if access.Index != "saml_idp_confirmations_pkey" || !strings.Contains(access.IndexCond, "tenant_id") || !strings.Contains(access.IndexCond, "confirmation_id") {
					t.Fatal("confirmation retirement lost composite primary-key bound", name, p)
				}
			}
			for _, child := range p.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		if sample == 0 {
			plan, err := json.Marshal(plans)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("query=%s SQL=%s Go-types=%v native-OIDs=%v formats=%v first-plan=%s", name, sql, types, oids, formats, plan)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT confirmation_retirement_sample"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		rows, _, _ = query(sql)
		var count int64
		for rows.Next() {
			values, err := rows.Values()
			if err != nil {
				rows.Close()
				t.Fatal("read confirmation preparation result", name, err)
			}
			if len(values) != 11 || values[0] == "" || len(values[1].([]byte)) != 2048 || values[2] != int64(1) || len(values[3].([]byte)) != 32 || len(values[4].([]byte)) != 32 || values[7] != nil || values[8] != nil || values[9] != nil || values[10] != nil {
				t.Fatal("confirmation preparation lost original pending custody", name)
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil {
			t.Fatal("execute exact confirmation retirement statement", name, err)
		}
		if !read {
			count = rows.CommandTag().RowsAffected()
		}
		if count != want {
			t.Fatal("wrong confirmation retirement cardinality", name, count, want)
		}
		if !read && want == 1 {
			var retired bool
			if err := tx.QueryRow(ctx, `SELECT retired_at>=issued_at AND retirement_command_id=$3
 AND completed_at IS NULL AND completion_command_id IS NULL AND binding_envelope IS NULL
 AND confirmation_key_version IS NULL AND browser_digest IS NULL AND form_digest IS NULL
 FROM sso_providers.saml_idp_confirmations WHERE tenant_id=$1 AND confirmation_id=$2`, args[0], args[4], args[6]).Scan(&retired); err != nil || !retired {
				t.Fatal("retirement statement did not persist exact terminal custody", name, err)
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT confirmation_retirement_sample; RELEASE SAVEPOINT confirmation_retirement_sample"); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s rows=%d; five warm client statement executions after one warmup min=%s median=%s max=%s; statement/lock timeout=1s; excludes EXPLAIN, setup, rollback, pool acquisition, coordinator and commit", name, want, elapsed[0], elapsed[2], elapsed[4])
}
