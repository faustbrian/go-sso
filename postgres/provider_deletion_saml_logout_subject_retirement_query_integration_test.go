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

// This disposable, source-owned schema measures the two new statements, not
// public deletion admission or canonical local-logout observation. The real
// deletion Work SQL commits before any rollback-only retirement measurement.
func TestNativeProviderDeletionSAMLLogoutSubjectRetirementQueryScale(t *testing.T) {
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
			t.Error("rollback logout-subject query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, ProviderMigrationSource{Version: 320},
		ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 323},
		ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		SAMLLogoutSubjectMigrationSource{Version: 394},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411},
		ProviderDeletionAdmissionMigrationSource{Version: 412},
		SAMLLogoutSubjectRetirementMigrationSource{Version: 828, ValidationVersion: 829},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load production logout-subject query schema", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install production logout-subject query schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "logout-retirement-hot", "logout-retirement-provider"
	for _, statement := range []string{
		`INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,protocol)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'logout-retirement-cold-'||(1+(n-16001)%100)::text END,
 'logout-retirement-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'logout-retirement-provider',sha256(convert_to('logout-retirement-issuer-'||n::text,'UTF8')),
 decode('01','hex'),1,1,3,decode('01','hex'),1,'saml' FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'logout-retirement-deletion-'||n::text,
 CASE WHEN n<=16000 THEN $1::text ELSE 'logout-retirement-cold-'||(1+(n-16001)%100)::text END,
 'logout-retirement-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'logout-retirement-provider',decode('01','hex'),sha256(convert_to('logout-retirement-effect-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('logout-retirement-issuance-'||n::text),'hex'),
 CASE WHEN n<=16000 THEN $1::text ELSE 'logout-retirement-cold-'||(1+(n-16001)%100)::text END,
 CASE WHEN n%2=0 THEN 'identity.sso.saml-acs' ELSE 'identity.sso.saml-idp-init' END,
 sha256(convert_to('logout-retirement-claim-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands (command_id,tenant_id,purpose)
 SELECT decode(md5('logout-retirement-issuance-'||n::text),'hex'),
 CASE WHEN n<=16000 THEN $1::text ELSE 'logout-retirement-cold-'||(1+(n-16001)%100)::text END,
 CASE WHEN n%2=0 THEN 'identity.sso.saml-acs' ELSE 'identity.sso.saml-idp-init' END
 FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.saml_logout_subjects
 (tenant_id,organization_id,provider_id,user_id,session_id,family_id,issuance_command_id,issuance_purpose,
 issued_at,expires_at,match_key_version,subject_digest,session_index_digest,subject_envelope)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'logout-retirement-cold-'||(1+(n-16001)%100)::text END,
 CASE WHEN n<=16000 THEN 'logout-retirement-org-16000' ELSE 'logout-retirement-org-40' END,
 'logout-retirement-provider','logout-retirement-user-'||(n%200)::text,
 'logout-retirement-session-'||n::text,'logout-retirement-family-'||n::text,
 decode(md5('logout-retirement-issuance-'||n::text),'hex'),
 CASE WHEN n%2=0 THEN 'identity.sso.saml-acs' ELSE 'identity.sso.saml-idp-init' END,
 statement_timestamp()-interval '1 day',statement_timestamp()+interval '29 days',1+n%3,
 sha256(convert_to('logout-retirement-subject-'||(n%200)::text,'UTF8')),
 CASE WHEN n%4<>0 THEN sha256(convert_to('logout-retirement-index-'||n::text,'UTF8')) END,
 decode(repeat(encode(sha256(convert_to('logout-retirement-envelope-'||n::text,'UTF8')),'hex'),64),'hex')
 FROM generate_series(1,20000) n`,
	} {
		if tag, err := tx.Exec(ctx, statement, tenant); err != nil || tag.RowsAffected() != 20000 {
			t.Fatal("seed constrained logout-subject history", err)
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
 trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('logout-retirement-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'logout-retirement-deletion-'||n::text,'identity-lifecycle-consumers-v1',4,2,
 encode(sha256(convert_to('logout-retirement-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending'
 FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed committed deletion receipt owners", err)
	}
	scopes := []struct {
		name, tenant, organization string
		id                         int
	}{
		{"dense", tenant, "logout-retirement-org-16000", 16000},
		{"sparse", "logout-retirement-cold-1", "logout-retirement-org-40", 19901},
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "logout-retirement-cascade-%d", scope.id))
		rows, _, _ := samlLogoutRelayQueryRows(t, ctx, tx, applyProviderDeletionSQL,
			[]any{scope.tenant, scope.organization, provider, "4", []byte{2}, "1", cascade[:16], "3", "saml", []byte{1}})
		values, err := pgx.CollectExactlyOneRow(rows, pgx.RowToMap)
		if err != nil || values["deletion_legal_hold"] != false || values["deletion_legal_hold_version"] != "1" {
			t.Fatal("apply exact source-owned provider deletion", err)
		}
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.saml_logout_subjects`); err != nil {
		t.Fatal("refresh logout-subject query statistics", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit exact provider deletions before measurement", err)
	}
	measurement, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx = measurement
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, hot, noIndex int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id=$1),
 count(*) FILTER(WHERE session_index_digest IS NULL),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','saml_logout_subjects')
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'valid',i.indisvalid) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','saml_logout_subjects'))
 FROM sso_providers.saml_logout_subjects`, tenant).Scan(&engine, &total, &hot, &noIndex, &columns, &indexes); err != nil || total != 20000 || hot != 16000 || noIndex != 5000 {
		t.Fatal("inspect representative logout-subject context", total, hot, noIndex, err)
	}
	t.Logf("PostgreSQL=%s subjects=%d hot-provider/tenant=%d absent-SessionIndex=%d; 100 cold scopes with 40 rows each, 200 recurring subjects, 3 match-key versions, 2048-byte synthetic envelopes, 20000 provider/effect/cascade rows; actual-types=%s actual-indexes=%s; real FKs/triggers, normal planner, refreshed statistics, warmed isolated data, no competing load", engine, total, hot, noIndex, columns, indexes)
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "logout-retirement-cascade-%d", scope.id))
		var issuance []byte
		if err := tx.QueryRow(ctx, "SELECT decode(md5('logout-retirement-issuance-'||$1::int::text),'hex')", scope.id).Scan(&issuance); err != nil {
			t.Fatal(err)
		}
		envelope := sha256.Sum256(fmt.Appendf(nil, "logout-retirement-envelope-%d", scope.id))
		digest := sha256.Sum256(bytes.Repeat(envelope[:], 64))
		user, session := fmt.Sprintf("logout-retirement-user-%d", scope.id%200), fmt.Sprintf("logout-retirement-session-%d", scope.id)
		prepare := []any{scope.tenant, scope.organization, provider, cascade[:16], issuance}
		write := append(slices.Clone(prepare), user, session, digest[:], bytes.Repeat([]byte{0x61}, 16), bytes.Repeat([]byte{0x62}, 16))
		for _, statement := range []struct {
			name, sql string
			args      []any
		}{
			{"prepare", prepareSAMLLogoutSubjectRetirementSQL, prepare},
			{"write", retireSAMLLogoutSubjectSQL, write},
		} {
			measureSAMLLogoutSubjectRetirement(t, ctx, tx, scope.name+"/"+statement.name, statement.sql, statement.args, user, session, digest[:], 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"issuance-miss", 4, bytes.Repeat([]byte{0x63}, 16)},
				{"organization-miss", 1, "logout-retirement-org-absent"},
				{"cascade-miss", 3, bytes.Repeat([]byte{0x64}, 16)},
			} {
				args := slices.Clone(statement.args)
				args[mismatch.index] = mismatch.value
				measureSAMLLogoutSubjectRetirement(t, ctx, tx, scope.name+"/"+statement.name+"/"+mismatch.name, statement.sql, args, user, session, digest[:], 0)
			}
		}
		wrongDigest := slices.Clone(write)
		wrongDigest[7] = bytes.Repeat([]byte{0x65}, 32)
		measureSAMLLogoutSubjectRetirement(t, ctx, tx, scope.name+"/write/digest-miss", retireSAMLLogoutSubjectSQL, wrongDigest, user, session, digest[:], 0)
	}
	var retained int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM sso_providers.saml_logout_subjects WHERE retired_at IS NULL AND subject_envelope IS NOT NULL AND match_key_version IS NOT NULL AND subject_digest IS NOT NULL").Scan(&retained); err != nil || retained != total {
		t.Fatal("rollback-only measurement changed committed subject custody", retained, err)
	}
	t.Log("No predecessor exists for these new statements; isolated incremental costs include the exact match-index key erasure, but exclude public local-logout/deletion admission, command observation, query-count amplification, pool acquisition, coordinator, commit, contention and production latency")
}

func measureSAMLLogoutSubjectRetirement(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, user, session string, digest []byte, want int64) {
	t.Helper()
	read := sql == prepareSAMLLogoutSubjectRetirementSQL
	query := func(statement string) (pgx.Rows, []uint32, []int16) {
		return samlLogoutRelayQueryRows(t, ctx, tx, statement, args)
	}
	if read {
		description, err := tx.Conn().Prepare(ctx, "", sql)
		if err != nil {
			t.Fatal("describe native subject-retirement preparation", err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
			t.Fatal("encode native subject-retirement preparation", err)
		}
		query = func(statement string) (pgx.Rows, []uint32, []int16) {
			return pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, statement, builder.ParamValues, description.ParamOIDs, builder.ParamFormats, nil)), description.ParamOIDs, builder.ParamFormats
		}
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT logout_subject_measurement"); err != nil {
		t.Fatal(err)
	}
	rows, oids, formats := query("EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + sql)
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
		wantOID, wantFormat := uint32(pgtype.TextOID), int16(pgtype.BinaryFormatCode)
		if read {
			wantFormat = pgtype.TextFormatCode
		}
		if _, binary := arg.([]byte); binary {
			wantOID, wantFormat = pgtype.ByteaOID, pgtype.BinaryFormatCode
		}
		if oids[i] != wantOID || formats[i] != wantFormat {
			rows.Close()
			t.Fatal("subject retirement changed native binding profile", name, i, oids, formats)
		}
	}
	wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("explain exact subject-retirement statement", name, err)
	}
	var plans []struct {
		Plan enforcementMutationQueryPlan `json:"Plan"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode subject-retirement plan", err)
	}
	var inspect func(enforcementMutationQueryPlan)
	inspect = func(p enforcementMutationQueryPlan) {
		rowBound := float64(1)
		if p.Node == "Bitmap Index Scan" && (p.Index == "saml_logout_subjects_pkey" || p.Index == "saml_logout_subjects_tenant_id_issuance_command_id_key") {
			// Index-key erasure is not HOT: rolled-back samples can leave
			// multiple versions, while the heap still yields one logical row.
			rowBound = 16
		}
		if p.Rows*p.Loops > rowBound || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
			t.Fatal("subject retirement exceeded bounded statement work", name, p)
		}
		if p.Relation != "" && strings.Contains(p.Node, "Scan") && p.Index == "" && p.Node != "Bitmap Heap Scan" {
			t.Fatal("subject retirement lost indexed relation access", name, p)
		}
		if p.Relation == "saml_logout_subjects" && strings.Contains(p.Node, "Scan") {
			access := p
			if p.Node == "Bitmap Heap Scan" && len(p.Plans) == 1 {
				access = p.Plans[0]
			}
			issuance := access.Index == "saml_logout_subjects_tenant_id_issuance_command_id_key" && strings.Contains(access.IndexCond, "issuance_command_id")
			session := !read && access.Index == "saml_logout_subjects_pkey" && strings.Contains(access.IndexCond, "session_id")
			// Both statements can prove the deliberately absent organization
			// empty before joining its provider. The read indexes provider
			// directly; the write may join the materialized provider later.
			emptyOrganization := want == 0 && args[1] == "logout-retirement-org-absent" && strings.HasSuffix(name, "/organization-miss") &&
				access.Index == "saml_logout_subject_match" && strings.Contains(access.IndexCond, "organization_id") &&
				strings.Contains(access.IndexCond, "logout-retirement-org-absent") && (!read || strings.Contains(access.IndexCond, "provider_id")) &&
				p.Rows == 0 && p.Filtered == 0 && p.JoinFiltered == 0 && p.RecheckFiltered == 0 && access.Rows == 0 &&
				p.ExactHeap == 0 && p.LossyHeap == 0 && p.HeapFetches == 0 && p.SharedHit+p.SharedRead <= 8
			if !strings.Contains(access.IndexCond, "tenant_id") || (!issuance && !session && !emptyOrganization) {
				t.Fatal("subject retirement lost unique original issuance or exact session lookup", name, p)
			}
		}
		for _, child := range p.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	t.Logf("query=%s SQL=%s Go-types=%v native-OIDs=%v formats=%v plan-with-write-buffers-and-WAL=%s", name, sql, types, oids, formats, wire)
	clear(wire)
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT logout_subject_measurement"); err != nil {
		t.Fatal(err)
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		started := time.Now()
		rows, _, _ = query(sql)
		var count int64
		for rows.Next() {
			var gotUser, gotSession string
			var gotDigest, retirementCommand, cascade, logout []byte
			var retiredAt *time.Time
			if err := rows.Scan(&gotUser, &gotSession, &gotDigest, &retiredAt, &retirementCommand, &cascade, &logout); err != nil || gotUser != user || gotSession != session || !bytes.Equal(gotDigest, digest) || retiredAt != nil || retirementCommand != nil || cascade != nil || logout != nil {
				rows.Close()
				t.Fatal("subject-retirement preparation lost exact original custody", name, err)
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil {
			t.Fatal("execute exact subject-retirement statement", name, err)
		}
		if !read {
			count = rows.CommandTag().RowsAffected()
		}
		if count != want {
			t.Fatal("subject retirement changed wrong cardinality", name, count, want)
		}
		if !read && want == 1 {
			var retired bool
			if err := tx.QueryRow(ctx, `SELECT retired_at>=issued_at AND retirement_command_id=$3
 AND retirement_cascade_id=$4 AND local_logout_command_id=$5
 AND match_key_version IS NULL AND subject_digest IS NULL AND session_index_digest IS NULL AND subject_envelope IS NULL
 FROM sso_providers.saml_logout_subjects WHERE tenant_id=$1 AND issuance_command_id=$2`, args[0], args[4], args[8], args[3], args[9]).Scan(&retired); err != nil || !retired {
				t.Fatal("subject retirement did not erase match keys and retain exact terminal correlation", name, err)
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT logout_subject_measurement"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT logout_subject_measurement"); err != nil {
		t.Fatal(err)
	}
	slices.Sort(elapsed)
	t.Logf("query=%s rows=%d; five warm client statement executions after one warmup min=%s median=%s max=%s; statement/lock timeout=1s; excludes EXPLAIN, fixture setup, rollback, pool acquisition, coordinator and commit", name, want, elapsed[0], elapsed[2], elapsed[4])
}
