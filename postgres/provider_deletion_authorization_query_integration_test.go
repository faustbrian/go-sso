//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNativeProviderDeletionAuthorizationQueryScale(t *testing.T) {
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
			t.Error("rollback session scope query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		kernel.AccountMigrationSource{Version: 22, Base: kernel.CredentialMigrationSource{Version: 21, Base: kernel.MigrationSource{}}},
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 323},
		LoginTransactionMigrationSource{Version: 324},
		ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411}, ProviderDeletionAdmissionMigrationSource{Version: 412},
		ProviderDeletionSessionSettlementMigrationSource{Version: 413},
		ProviderDeletionSessionSourceManifestMigrationSource{Version: 414},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load actual provider and account scope schema", err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install actual provider and account scope schema", err)
			}
		}
	}
	// Prepare the exact catalog entry in this rollback-only fixture. The
	// inventory page suite separately executes the actual concurrent builds.
	if _, err := tx.Exec(ctx, strings.Replace(providerDeletionSessionSPInventorySQL, " CONCURRENTLY", "", 1)); err != nil {
		t.Fatal("install the empty scope-fixture index", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider, _ = "session-scope-hot", "session-scope-provider", "session-scope-user"
	scopes := []struct {
		name, tenant, organization, namespace string
		number                                int
	}{
		{name: "dense", tenant: tenant, organization: "session-scope-org-16000", number: 16000},
		{name: "sparse", tenant: "session-scope-cold-1", organization: "session-scope-org-40", number: 19901},
	}
	for i := range scopes {
		scopes[i].namespace, err = SSOSAMLAccountProviderNamespace(organization.ID(scopes[i].organization), sso.ProviderID(provider))
		if err != nil {
			t.Fatal(err)
		}
	}
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("session-scope-contract-v1"))}
	for _, statement := range []string{
		`INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,protocol,deletion_cascade_id)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'session-scope-cold-'||(1+(n-16001)%100)::text END,
 'session-scope-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'session-scope-provider',sha256(convert_to('session-scope-issuer-'||n::text,'UTF8')),decode('01','hex'),1,1,4,decode('01','hex'),1,'saml',
 substring(sha256(convert_to('session-scope-cascade-'||n::text,'UTF8')) FROM 1 FOR 16) FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.command_effects(command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'session-scope-command-'||n::text,
 CASE WHEN n<=16000 THEN $1::text ELSE 'session-scope-cold-'||(1+(n-16001)%100)::text END,
 'session-scope-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,'session-scope-provider',
 decode('01','hex'),sha256(convert_to('session-scope-command-'||n::text,'UTF8')),1 FROM generate_series(1,20000) n`,
	} {
		if tag, err := tx.Exec(ctx, statement, tenant); err != nil || tag.RowsAffected() != 20000 {
			t.Fatal("seed skewed provider and retained effect owners", err)
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,trigger_event_id,
 trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('session-scope-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'session-scope-command-'||n::text,'identity-lifecycle-consumers-v1',4,2,
 encode(sha256(convert_to('session-scope-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending' FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed exact pending deletion generations", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT c.cascade_id,c.generation,u.id,1,$1,'pending' FROM sso_providers.provider_deletion_cascades c
 CROSS JOIN unnest($2::text[]) u(id)`, contract.Fingerprint[:], providerDeletionConsumers[:]); err != nil || tag.RowsAffected() != 180000 {
		t.Fatal("seed the complete nine-consumer manifests", err)
	}

	for _, source := range []migrations.Source{
		ProviderDeletionSessionConsumerMigrationSource{Version: 415, ValidationVersion: 416},
		ProviderDeletionSessionCacheConsumerMigrationSource{Version: 417, ValidationVersion: 418},
		ProviderDeletionAuditConsumerMigrationSource{Version: 419, ValidationVersion: 420},
		ProviderDeletionOrganizationConsumerMigrationSource{Version: 421, ValidationVersion: 422},
		ProviderDeletionAuthorizationConsumerMigrationSource{Version: 423, ValidationVersion: 424},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects; ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.provider_deletion_consumers; SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var volumes, columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT jsonb_agg(jsonb_build_object('table',relname,'rows',n_live_tup)) FROM pg_stat_user_tables WHERE schemaname='sso_providers'),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod))) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='sso_providers' AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready)) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='sso_providers')`).Scan(&engine, &volumes, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s; seeded 20000 providers/effects/cascades and 180000 consumers; dense tenant=16000, sparse=100 tenants x 40; volumes=%s types=%s indexes=%s; normal planner, isolated warmed data, no competing load", engine, volumes, columns, indexes)
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
		want := []any{"4", "1", fmt.Sprintf("%x", event[:]), "pending", nil, nil, nil, nil, nil}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"preflight", selectProviderDeletionAuthorizationConsumerApplicationSQL, false},
			{"work", lockProviderDeletionAuthorizationConsumerApplicationSQL, true},
			{"recovery", recoverProviderDeletionAuthorizationConsumerApplicationSQL, true},
		} {
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/"+mode.name, mode.sql, args, mode.work, want, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"tenant", 0, "absent"}, {"cascade", 3, bytes.Repeat([]byte{0x77}, 16)}, {"generation", 4, "2"}, {"contract", 7, bytes.Repeat([]byte{0x78}, 32)},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/"+mode.name+"/"+mismatch.name, mode.sql, miss, mode.work, nil, 0)
			}
		}
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], bytes.Repeat([]byte{0x31}, 16), time.Now().UTC().Truncate(time.Microsecond), bytes.Repeat([]byte{0x32}, 16), int64(7), []byte{1}}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/update", updateProviderDeletionAuthorizationConsumerApplicationSQL, update, true, nil, 1)
		miss := slices.Clone(update)
		miss[3] = bytes.Repeat([]byte{0x78}, 32)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/update-contract-miss", updateProviderDeletionAuthorizationConsumerApplicationSQL, miss, true, nil, 0)
	}
	var plan []byte
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+providerDeletionAuthorizationSourceRetentionSQL).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	t.Logf("retention-plan=%s", plan)
	for range 5 {
		started := time.Now()
		var retained bool
		if err := tx.QueryRow(ctx, providerDeletionAuthorizationSourceRetentionSQL).Scan(&retained); err != nil || !retained {
			t.Fatal("retained validated native source guard", err)
		}
		t.Logf("retention-query=%s no parameters, warmed native driver read", time.Since(started))
	}
}

func measureProviderDeletionAuthorizationRead(t *testing.T, ctx context.Context, tx pgx.Tx, name, statement string, args []any, work bool, want []any, count int64) {
	t.Helper()
	if work {
		measureProviderDeletionSettlementStatement(t, ctx, tx, name, statement, args, true, want, count)
		return
	}
	description, err := tx.Conn().Prepare(ctx, "", statement)
	if err != nil {
		t.Fatal(err)
	}
	var bindings pgx.ExtendedQueryBuilder
	if err := bindings.Build(tx.Conn().TypeMap(), description, args); err != nil {
		t.Fatal(err)
	}
	query := func(sql string) pgx.Rows {
		return pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, sql, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
	}
	var plans []struct{ Plan enforcementMutationQueryPlan }
	wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement), pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal(err)
	}
	var inspect func(enforcementMutationQueryPlan)
	inspect = func(p enforcementMutationQueryPlan) {
		if p.Rows*p.Loops > 1 || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
			t.Fatal("unbounded authorization point read", name, p)
		}
		if p.Relation != "" && strings.Contains(p.Node, "Scan") && p.Index == "" && p.Node != "Bitmap Heap Scan" {
			t.Fatal("authorization lost indexed lookup", name, p)
		}
		for _, child := range p.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("query=%s SQL=%s Go-types=%v native-OIDs=%v formats=%v plan=%s", name, statement, types, description.ParamOIDs, bindings.ParamFormats, wire)
	for range 5 {
		started := time.Now()
		rows := query(statement)
		var observed int64
		for rows.Next() {
			actual, err := rows.Values()
			if err != nil || !reflect.DeepEqual(actual, want) {
				rows.Close()
				t.Fatal("exact authorization read", name, actual, want, err)
			}
			observed++
		}
		rows.Close()
		if rows.Err() != nil || observed != count {
			t.Fatal("authorization read cardinality", name, observed, rows.Err())
		}
		t.Logf("query=%s returned=%d elapsed=%s; warmed isolated driver, excludes EXPLAIN/setup/pool/commit", name, observed, time.Since(started))
	}
}
