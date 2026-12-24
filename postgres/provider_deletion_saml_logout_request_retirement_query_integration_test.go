//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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

// Only the two new storage statements are measured. Public native acceptance
// owns authenticated request/response production and deletion admission; this
// disposable schema commits the exact deletion Work SQL before measurements.
func TestNativeProviderDeletionSAMLLogoutRequestRetirementQueryScale(t *testing.T) {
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
			t.Error("rollback request-retirement query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, ProviderMigrationSource{Version: 320},
		ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 323},
		ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		SAMLLogoutSubjectMigrationSource{Version: 394}, SAMLLogoutRequestMigrationSource{Version: 395},
		SAMLLogoutResponseMigrationSource{Version: 396},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411},
		ProviderDeletionAdmissionMigrationSource{Version: 412},
		SAMLLogoutRequestRetirementMigrationSource{Version: 830, ValidationVersion: 831},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load production request-retirement query schema", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install production request-retirement query schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "request-retirement-hot", "request-retirement-provider"
	for _, statement := range []string{
		`INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,protocol)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'request-retirement-cold-'||(1+(n-16001)%100)::text END,
 'request-retirement-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'request-retirement-provider',sha256(convert_to('request-retirement-issuer-'||n::text,'UTF8')),
 decode('01','hex'),1,1,3,decode('01','hex'),1,'saml' FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'request-retirement-deletion-'||n::text,
 CASE WHEN n<=16000 THEN $1::text ELSE 'request-retirement-cold-'||(1+(n-16001)%100)::text END,
 'request-retirement-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'request-retirement-provider',decode('01','hex'),sha256(convert_to('request-retirement-effect-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('request-retirement-start-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'request-retirement-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.saml-logout-start',sha256(convert_to('request-retirement-claim-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands (command_id,tenant_id,purpose)
 SELECT substring(sha256(convert_to('request-retirement-start-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'request-retirement-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.saml-logout-start' FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.saml_logout_requests
 (tenant_id,organization_id,provider_id,request_id,start_command_id,issued_at,expires_at,request_envelope)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'request-retirement-cold-'||(1+(n-16001)%100)::text END,
 CASE WHEN n<=16000 THEN 'request-retirement-org-16000' ELSE 'request-retirement-org-40' END,
 'request-retirement-provider',
 '_'||translate(rtrim(encode(substring(sha256(convert_to('request-retirement-start-'||n::text,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_'),
 substring(sha256(convert_to('request-retirement-start-'||n::text,'UTF8')) FROM 1 FOR 16),
 statement_timestamp()-interval '1 day',statement_timestamp()-interval '1 day'+interval '5 minutes',
 decode(repeat(encode(sha256(convert_to('request-retirement-envelope-'||n::text,'UTF8')),'hex'),64),'hex')
 FROM generate_series(1,20000) n`,
	} {
		if tag, err := tx.Exec(ctx, statement, tenant); err != nil || tag.RowsAffected() != 20000 {
			t.Fatal("seed constrained request-retirement history", err)
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.saml_logout_responses
 (tenant_id,request_id,response_id_digest,response_digest,status_code,status_subcode,settled_at)
 SELECT tenant_id,request_id,sha256(convert_to('request-retirement-response-id-'||request_id,'UTF8')),
 sha256(convert_to('request-retirement-response-'||request_id,'UTF8')),
 'urn:oasis:names:tc:SAML:2.0:status:Success','',issued_at+interval '1 minute'
 FROM sso_providers.saml_logout_requests WHERE start_command_id NOT IN (
 substring(sha256(convert_to('request-retirement-start-15999','UTF8')) FROM 1 FOR 16),
 substring(sha256(convert_to('request-retirement-start-19801','UTF8')) FROM 1 FOR 16))`); err != nil || tag.RowsAffected() != 19998 {
		t.Fatal("seed dense and sparse signed-receipt storage with two missing receipts", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
 trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('request-retirement-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'request-retirement-deletion-'||n::text,'identity-lifecycle-consumers-v1',4,2,
 encode(sha256(convert_to('request-retirement-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending'
 FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed source-owned deletion receipt storage", err)
	}
	scopes := []struct {
		name, tenant, organization string
		id, unreceipted            int
	}{
		{"dense", tenant, "request-retirement-org-16000", 16000, 15999},
		{"sparse", "request-retirement-cold-1", "request-retirement-org-40", 19901, 19801},
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "request-retirement-cascade-%d", scope.id))
		rows, _, _ := samlLogoutRelayQueryRows(t, ctx, tx, applyProviderDeletionSQL,
			[]any{scope.tenant, scope.organization, provider, "4", []byte{2}, "1", cascade[:16], "3", "saml", []byte{1}})
		values, err := pgx.CollectExactlyOneRow(rows, pgx.RowToMap)
		if err != nil || values["deletion_legal_hold"] != false || values["deletion_legal_hold_version"] != "1" {
			t.Fatal("apply exact deletion Work predecessor", err)
		}
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.saml_logout_requests;
 ANALYZE sso_providers.saml_logout_responses`); err != nil {
		t.Fatal("refresh request-retirement query statistics", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit provider deletions before query measurement", err)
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
	var requests, replies, hot int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT count(*) FROM sso_providers.saml_logout_requests),count(*),count(*) FILTER(WHERE tenant_id=$1),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','saml_logout_requests','saml_logout_responses')
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'valid',i.indisvalid) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','saml_logout_requests','saml_logout_responses'))
 FROM sso_providers.saml_logout_responses`, tenant).Scan(&engine, &requests, &replies, &hot, &columns, &indexes); err != nil || requests != 20000 || replies != 19998 || hot != 15999 {
		t.Fatal("inspect representative request/reply context", requests, replies, hot, err)
	}
	t.Logf("PostgreSQL=%s requests=%d replies=%d hot-tenant-replies=%d; 16000 hot requests, 100 cold scopes with 40 requests each, one absent receipt per measured scope, 20000 provider/effect/cascade owners, 2048-byte synthetic envelopes; actual-types=%s actual-indexes=%s; real FKs/triggers, normal planner, refreshed statistics, one isolated primary, warmed data, no competing load", engine, requests, replies, hot, columns, indexes)
	command := func(n int) []byte {
		digest := sha256.Sum256(fmt.Appendf(nil, "request-retirement-start-%d", n))
		return digest[:16]
	}
	requestID := func(n int) string { return "_" + base64.RawURLEncoding.EncodeToString(command(n)) }
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "request-retirement-cascade-%d", scope.id))
		id := requestID(scope.id)
		envelope := sha256.Sum256(fmt.Appendf(nil, "request-retirement-envelope-%d", scope.id))
		original := sha256.Sum256(bytes.Repeat(envelope[:], 64))
		responseID := sha256.Sum256([]byte("request-retirement-response-id-" + id))
		response := sha256.Sum256([]byte("request-retirement-response-" + id))
		prepare := []any{scope.tenant, scope.organization, provider, cascade[:16], command(scope.id)}
		write := append(slices.Clone(prepare), id, original[:], responseID[:], response[:], bytes.Repeat([]byte{0x51}, 16))
		for _, statement := range []struct {
			name, sql string
			args      []any
		}{
			{"prepare", prepareSettledSAMLLogoutRequestSQL, prepare},
			{"write", retireSettledSAMLLogoutRequestSQL, write},
		} {
			measureSettledSAMLLogoutRequestRetirement(t, ctx, tx, scope.name+"/"+statement.name, statement.sql, statement.args, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"start-miss", 4, bytes.Repeat([]byte{0x52}, 16)},
				{"organization-miss", 1, "request-retirement-org-absent"},
				{"cascade-miss", 3, bytes.Repeat([]byte{0x53}, 16)},
			} {
				args := slices.Clone(statement.args)
				args[mismatch.index] = mismatch.value
				measureSettledSAMLLogoutRequestRetirement(t, ctx, tx, scope.name+"/"+statement.name+"/"+mismatch.name, statement.sql, args, 0)
			}
			unreceipted := slices.Clone(statement.args)
			unreceipted[4] = command(scope.unreceipted)
			if statement.name == "write" {
				unreceipted[5] = requestID(scope.unreceipted)
				wire := sha256.Sum256(fmt.Appendf(nil, "request-retirement-envelope-%d", scope.unreceipted))
				digest := sha256.Sum256(bytes.Repeat(wire[:], 64))
				id := sha256.Sum256([]byte("request-retirement-response-id-" + requestID(scope.unreceipted)))
				response := sha256.Sum256([]byte("request-retirement-response-" + requestID(scope.unreceipted)))
				unreceipted[6], unreceipted[7], unreceipted[8] = digest[:], id[:], response[:]
			}
			measureSettledSAMLLogoutRequestRetirement(t, ctx, tx, scope.name+"/"+statement.name+"/receipt-miss", statement.sql, unreceipted, 0)
		}
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"request-key-miss", 5, requestID(20001)},
			{"request-digest-miss", 6, bytes.Repeat([]byte{0x54}, 32)},
			{"response-id-miss", 7, bytes.Repeat([]byte{0x55}, 32)},
			{"response-digest-miss", 8, bytes.Repeat([]byte{0x56}, 32)},
		} {
			args := slices.Clone(write)
			args[mismatch.index] = mismatch.value
			measureSettledSAMLLogoutRequestRetirement(t, ctx, tx, scope.name+"/write/"+mismatch.name, retireSettledSAMLLogoutRequestSQL, args, 0)
		}
	}
	var retained, receipts int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM sso_providers.saml_logout_requests WHERE retired_at IS NULL AND request_envelope IS NOT NULL),
 (SELECT count(*) FROM sso_providers.saml_logout_responses)`).Scan(&retained, &receipts); err != nil || retained != requests || receipts != replies {
		t.Fatal("rollback-only measurements changed original request/receipt population", retained, receipts, err)
	}
	t.Log("New statements have no predecessor; these incremental statement measurements exclude signature/decryption, local logout/settlement/deletion admission, full-operation query count, pool acquisition, coordinator, commit, contention and production latency")
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The deletion inventory page walks only this provider's index prefix.
	if _, err := conn.Exec(ctx, samlLogoutRequestDeletionInventorySQL); err != nil {
		t.Fatal("build the logout request deletion inventory index", err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE sso_providers.saml_logout_requests`); err != nil {
		t.Fatal(err)
	}
	ordered := func(tenant, organization string) [][]byte {
		rows, err := conn.Query(ctx, `SELECT start_command_id FROM sso_providers.saml_logout_requests
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 ORDER BY start_command_id`, tenant, organization, provider)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	for _, scope := range scopes {
		keys := ordered(scope.tenant, scope.organization)
		for _, page := range []struct {
			name  string
			after []byte
			from  int
		}{{"first", []byte{}, 0}, {"middle", keys[len(keys)/2], len(keys)/2 + 1}} {
			want := keys[page.from:min(page.from+65, len(keys))]
			measureSAMLLogoutRequestInventoryPage(t, ctx, conn, scope.name+"/"+page.name,
				[]any{scope.tenant, scope.organization, provider, page.after, int32(65)}, want)
		}
	}
}

func measureSAMLLogoutRequestInventoryPage(t *testing.T, ctx context.Context, conn *pgx.Conn, name string, args []any, want [][]byte) {
	t.Helper()
	explain, err := conn.Query(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+fmt.Sprintf(providerDeletionSAMLLogoutRequestPageSQL, samlLogoutReceiptColumn(true)), args...)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := pgx.CollectExactlyOneRow(explain, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("explain logout request inventory page", name, err)
	}
	var plans []struct {
		Plan enforcementMutationQueryPlan `json:"Plan"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode logout request inventory plan", name, err)
	}
	found := false
	var inspect func(enforcementMutationQueryPlan)
	inspect = func(p enforcementMutationQueryPlan) {
		if p.Node == "Sort" || p.TempRead+p.TempWritten != 0 || p.Filtered*p.Loops > 0 || p.SharedHit+p.SharedRead > 1024 {
			t.Fatal("inventory page did growing work", name, p)
		}
		if p.Relation == "saml_logout_requests" {
			if p.Index != "saml_logout_requests_deletion_inventory_idx" || p.Rows*p.Loops > 65 ||
				!strings.Contains(p.IndexCond, "provider_id") || !strings.Contains(p.IndexCond, "start_command_id") {
				t.Fatal("inventory page lost its bounded provider keyset index", name, p)
			}
			found = true
		}
		for _, child := range p.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if !found {
		t.Fatal("inventory page never read its index", name)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, wire); err != nil {
		t.Fatal(err)
	}
	t.Logf("query=%s plan=%s", name, compact.Bytes())
	rows, err := conn.Query(ctx, fmt.Sprintf(providerDeletionSAMLLogoutRequestPageSQL, samlLogoutReceiptColumn(true)), args...)
	if err != nil {
		t.Fatal(err)
	}
	got := 0
	for rows.Next() {
		var start []byte
		var retired, settled bool
		if err := rows.Scan(&start, &retired, &settled); err != nil || got >= len(want) || !bytes.Equal(start, want[got]) || retired {
			rows.Close()
			t.Fatal("inventory page changed native keyset order", name, got, err)
		}
		got++
	}
	rows.Close()
	if rows.Err() != nil || got != len(want) {
		t.Fatal("inventory page cardinality", name, got, len(want), rows.Err())
	}
}

func measureSettledSAMLLogoutRequestRetirement(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, want int64) {
	t.Helper()
	read := sql == prepareSettledSAMLLogoutRequestSQL
	query := func(statement string) (pgx.Rows, []uint32, []int16) {
		return samlLogoutRelayQueryRows(t, ctx, tx, statement, args)
	}
	if read {
		description, err := tx.Conn().Prepare(ctx, "", sql)
		if err != nil {
			t.Fatal("describe native request-retirement preparation", err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
			t.Fatal("encode native request-retirement preparation", err)
		}
		query = func(statement string) (pgx.Rows, []uint32, []int16) {
			return pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, statement, builder.ParamValues, description.ParamOIDs, builder.ParamFormats, nil)), description.ParamOIDs, builder.ParamFormats
		}
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT settled_request_measurement"); err != nil {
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
			t.Fatal("request retirement changed native binding profile", name, i, oids, formats)
		}
	}
	wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("explain exact request-retirement statement", name, err)
	}
	var plans []struct {
		Plan enforcementMutationQueryPlan `json:"Plan"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode request-retirement plan", err)
	}
	var inspect func(enforcementMutationQueryPlan)
	inspect = func(p enforcementMutationQueryPlan) {
		pointKey := strings.Contains(p.IndexCond, "tenant_id") && (strings.Contains(p.IndexCond, "start_command_id") || strings.Contains(p.IndexCond, "request_id"))
		rowBound := float64(1)
		if p.Node == "Bitmap Index Scan" && pointKey {
			// Rollback-only updates can leave index-visible tuple versions;
			// the heap must still examine at most one logical request.
			rowBound = 16
		}
		if p.Rows*p.Loops > rowBound || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.RecheckFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
			t.Fatal("request retirement exceeded bounded statement work", name, p)
		}
		if p.Relation != "" && strings.Contains(p.Node, "Scan") {
			access := p
			if p.Node == "Bitmap Heap Scan" && len(p.Plans) == 1 {
				access = p.Plans[0]
			}
			if access.Index == "" {
				t.Fatal("request retirement lost indexed relation access", name, p)
			}
			keyed := strings.Contains(access.IndexCond, "tenant_id") &&
				(strings.Contains(access.IndexCond, "start_command_id") || strings.Contains(access.IndexCond, "request_id") ||
					(p.Relation == "saml_logout_responses" && strings.Contains(access.IndexCond, "response_id_digest")))
			// The same deliberately empty scoped partition is valid for
			// either statement; no populated hit gets this alternative.
			emptyScope := want == 0 && args[1] == "request-retirement-org-absent" && strings.HasSuffix(name, "/organization-miss") &&
				strings.Contains(access.IndexCond, "tenant_id") && strings.Contains(access.IndexCond, "organization_id") &&
				strings.Contains(access.IndexCond, "request-retirement-org-absent") &&
				p.Rows == 0 && access.Rows == 0 && p.Filtered == 0 && p.JoinFiltered == 0 && p.RecheckFiltered == 0 &&
				p.ExactHeap == 0 && p.LossyHeap == 0 && p.HeapFetches == 0 && p.SharedHit+p.SharedRead <= 8
			if (p.Relation == "saml_logout_requests" || p.Relation == "saml_logout_responses") && !keyed && !emptyScope {
				t.Fatal("request/receipt access lost its bounded exact key", name, p)
			}
		}
		for _, child := range p.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	t.Logf("query=%s SQL=%s Go-types=%v native-OIDs=%v formats=%v plan-with-buffers-and-WAL=%s", name, sql, types, oids, formats, wire)
	clear(wire)
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT settled_request_measurement"); err != nil {
		t.Fatal(err)
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		started := time.Now()
		rows, _, _ = query(sql)
		var count int64
		for rows.Next() {
			var request, version string
			var issued, expires time.Time
			var envelope, retirementCommand, retirementCascade, responseID, response []byte
			var retiredAt *time.Time
			if err := rows.Scan(&request, &issued, &expires, &envelope, &retiredAt, &retirementCommand, &retirementCascade, &responseID, &response, &version); err != nil {
				rows.Close()
				t.Fatal("read request-retirement preparation", name, err)
			}
			wantRequest := "_" + base64.RawURLEncoding.EncodeToString(args[4].([]byte))
			wantID := sha256.Sum256([]byte("request-retirement-response-id-" + wantRequest))
			wantResponse := sha256.Sum256([]byte("request-retirement-response-" + wantRequest))
			if request != wantRequest || !expires.Equal(issued.Add(5*time.Minute)) || len(envelope) != 2048 || retiredAt != nil || retirementCommand != nil || retirementCascade != nil || !bytes.Equal(responseID, wantID[:]) || !bytes.Equal(response, wantResponse[:]) || version != "4" {
				t.Fatal("request retirement preparation lost original request/receipt custody", name)
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil {
			t.Fatal("execute exact request-retirement statement", name, err)
		}
		if !read {
			count = rows.CommandTag().RowsAffected()
		}
		if count != want {
			t.Fatal("request retirement changed wrong cardinality", name, count, want)
		}
		if !read && want == 1 {
			var exact bool
			if err := tx.QueryRow(ctx, `SELECT isfinite(r.retired_at) AND r.retirement_command_id=$3
 AND r.retirement_cascade_id=$4 AND r.request_envelope IS NULL
 AND t.response_id_digest=$5 AND t.response_digest=$6
 FROM sso_providers.saml_logout_requests r JOIN sso_providers.saml_logout_responses t USING(tenant_id,request_id)
 WHERE r.tenant_id=$1 AND r.start_command_id=$2`, args[0], args[4], args[9], args[3], args[7], args[8]).Scan(&exact); err != nil || !exact {
				t.Fatal("retirement did not clear exact request custody while preserving settlement", name, err)
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT settled_request_measurement"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT settled_request_measurement"); err != nil {
		t.Fatal(err)
	}
	slices.Sort(elapsed)
	t.Logf("query=%s rows=%d; five warm client statement executions after one warmup min=%s median=%s max=%s; statement/lock timeout=1s; excludes EXPLAIN, setup, rollback, pool acquisition, coordinator and commit", name, want, elapsed[0], elapsed[2], elapsed[4])
}
