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

// This reuses the populated native provider-deletion query fixture and scalar
// measurement helpers. It measures only the SSO consumer's incremental SQL, not
// the donor's already-measured inventory/settlement, signatures or coordinator.
func TestNativeProviderDeletionSCIMConsumerQueryScale(t *testing.T) {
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
			t.Error("rollback SCIM consumer query fixture", err)
		}
	})
	install := func(source migrations.Source) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native provider deletion schema", err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native provider deletion schema", err)
			}
		}
	}
	for _, source := range []migrations.Source{
		kernel.AccountMigrationSource{Version: 22, Base: kernel.CredentialMigrationSource{Version: 21, Base: kernel.MigrationSource{}}},
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 323},
		LoginTransactionMigrationSource{Version: 324}, ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411}, ProviderDeletionAdmissionMigrationSource{Version: 412},
		ProviderDeletionSessionSettlementMigrationSource{Version: 413}, ProviderDeletionSessionSourceManifestMigrationSource{Version: 414},
	} {
		install(source)
	}
	if _, err := tx.Exec(ctx, strings.Replace(providerDeletionSessionSPInventorySQL, " CONCURRENTLY", "", 1)); err != nil {
		t.Fatal("install existing empty-fixture inventory index", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "session-scope-hot", "session-scope-provider"
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("scim-consumer-query-contract-v1"))}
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
			t.Fatal("seed skewed provider and original-command owners", err)
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,trigger_event_id,
 trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('session-scope-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'session-scope-command-'||n::text,'identity-lifecycle-consumers-v1',4,2,
 encode(sha256(convert_to('session-scope-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending' FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed pending original deletion sources", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT c.cascade_id,c.generation,u.id,1,$1,'pending' FROM sso_providers.provider_deletion_cascades c
 CROSS JOIN unnest($2::text[]) u(id)`, contract.Fingerprint[:], providerDeletionConsumers[:]); err != nil || tag.RowsAffected() != 180000 {
		t.Fatal("seed all nine current consumers", err)
	}
	for _, source := range []migrations.Source{
		ProviderDeletionSessionConsumerMigrationSource{Version: 415, ValidationVersion: 416},
		ProviderDeletionSessionCacheConsumerMigrationSource{Version: 417, ValidationVersion: 418},
		ProviderDeletionAuditConsumerMigrationSource{Version: 419, ValidationVersion: 420},
		ProviderDeletionOrganizationConsumerMigrationSource{Version: 421, ValidationVersion: 422},
		ProviderDeletionAuthorizationConsumerMigrationSource{Version: 423, ValidationVersion: 424},
	} {
		install(source)
	}
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "pre-expansion/authorization", providerDeletionAuthorizationSourceRetentionSQL, true)
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "pre-expansion/scim", providerDeletionSCIMProofGuardSQL, false)
	history, err := (ProviderDeletionSCIMConsumerMigrationSource{Version: 425, ValidationVersion: 426}).Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("load separate SCIM consumer phases", err)
	}
	if _, err := tx.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("expand SCIM proof layout", err)
	}
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "expanded/authorization", providerDeletionAuthorizationSourceRetentionSQL, true)
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "expanded/scim-not-validated", providerDeletionSCIMProofGuardSQL, false)
	if _, err := tx.Exec(ctx, history[1].UpSQL()); err != nil {
		t.Fatal("validate and retain original authorization guard identity", err)
	}
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "validated/authorization", providerDeletionAuthorizationSourceRetentionSQL, true)
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "validated/scim", providerDeletionSCIMProofGuardSQL, true)
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "directory-uninstalled", providerDeletionSCIMOrganizationGuardSQL, false)
	directory, err := (ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 427, ValidationVersion: 428}).Load(ctx)
	if err != nil || len(directory) != 2 {
		t.Fatal("load directory consumer phases", err)
	}
	if _, err := tx.Exec(ctx, directory[0].UpSQL()); err != nil {
		t.Fatal("expand the directory proof layout", err)
	}
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "directory-unvalidated", providerDeletionSCIMOrganizationGuardSQL, false)
	if _, err := tx.Exec(ctx, directory[1].UpSQL()); err != nil {
		t.Fatal("validate the directory proof layout", err)
	}
	measureProviderDeletionSCIMProofGuard(t, ctx, tx, "directory-validated", providerDeletionSCIMOrganizationGuardSQL, true)
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects; ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.provider_deletion_consumers; SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod))) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='sso_providers' AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready)) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='sso_providers')`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s; 20000 providers/effects/cascades, 180000 nine-consumer rows; dense tenant=16000, sparse=100 tenants x40; types=%s indexes=%s; synthetic local normal-planner warm serial approximation, no concurrent load", engine, columns, indexes)
	for _, scope := range []struct {
		name, tenant, organization string
		number                     int
	}{
		{"dense", tenant, "session-scope-org-16000", 16000},
		{"sparse", "session-scope-cold-1", "session-scope-org-40", 19901},
	} {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
		want := []any{"4", fmt.Sprintf("%x", event[:]), "pending", nil, nil, nil, nil}
		for _, mode := range []struct {
			name, sql  string
			work       bool
			membership bool
		}{
			{"preflight", selectProviderDeletionSCIMConsumerSQL, false, false},
			{"work", lockProviderDeletionSCIMConsumerSQL, true, false},
			{"membership-preflight", selectProviderDeletionSCIMMembershipSourceSQL, false, true},
			{"membership-work", lockProviderDeletionSCIMMembershipSourceSQL, true, true},
		} {
			expected := want
			if mode.membership {
				expected = []any{"4", "1"}
			}
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/"+mode.name, mode.sql, args, mode.work, expected, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"tenant", 0, "absent"}, {"organization", 1, "absent"}, {"provider", 2, "absent"},
				{"cascade", 3, bytes.Repeat([]byte{0x71}, 16)}, {"generation", 4, "2"},
				{"event", 5, "unrelated.event.v1"}, {"contract-version", 6, int64(2)},
				{"contract-fingerprint", 7, bytes.Repeat([]byte{0x72}, 32)},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/"+mode.name+"/"+mismatch.name, mode.sql, miss, mode.work, nil, 0)
			}
		}
		at := time.Now().UTC().Truncate(time.Microsecond)
		command := bytes.Repeat([]byte{0x31}, 16)
		// Physical shape is intentional here; signature and terminal-donor proof
		// are exercised by the separate native consumer acceptance tests.
		wire := []byte{1}
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command, at, int64(7), wire}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/update", updateProviderDeletionSCIMConsumerSQL, update, true, nil, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"cascade", 0, bytes.Repeat([]byte{0x73}, 16)}, {"generation", 1, "2"},
			{"contract-version", 2, int64(2)}, {"contract-fingerprint", 3, bytes.Repeat([]byte{0x74}, 32)},
		} {
			miss := slices.Clone(update)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/update/"+mismatch.name, updateProviderDeletionSCIMConsumerSQL, miss, true, nil, 0)
		}
		if _, err := tx.Exec(ctx, `SAVEPOINT scim_consumer_outcome`); err != nil {
			t.Fatal(err)
		}
		var before, after []byte
		const siblings = `SELECT jsonb_agg(to_jsonb(u) ORDER BY consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id<>'scim'`
		if err := tx.QueryRow(ctx, siblings, update[:2]...).Scan(&before); err != nil {
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, updateProviderDeletionSCIMConsumerSQL, update...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("apply exact selected SCIM consumer", err)
		}
		// pgx returns the same instant in its default local scan location.
		applied := []any{"4", fmt.Sprintf("%x", event[:]), "applied", command, at.Local(), int64(7), wire}
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/applied-preflight", selectProviderDeletionSCIMConsumerSQL, args, false, applied, 1)
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/applied-work", lockProviderDeletionSCIMConsumerSQL, args, true, applied, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/update-already-applied", updateProviderDeletionSCIMConsumerSQL, update, true, nil, 0)
		if err := tx.QueryRow(ctx, siblings, update[:2]...).Scan(&after); err != nil || !bytes.Equal(before, after) {
			t.Fatal("SCIM closure changed another admitted consumer", err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT scim_consumer_outcome; RELEASE SAVEPOINT scim_consumer_outcome`); err != nil {
			t.Fatal(err)
		}
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/rollback-pending", lockProviderDeletionSCIMConsumerSQL, args, true, want, 1)
		directoryPending := []any{"4", "1", fmt.Sprintf("%x", event[:]), "pending", nil, nil, nil, nil}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"directory-read", selectProviderDeletionSCIMOrganizationConsumerSQL, false},
			{"directory-lock", lockProviderDeletionSCIMOrganizationConsumerSQL, true},
			{"directory-recovery", recoverProviderDeletionSCIMOrganizationConsumerSQL, true},
		} {
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/"+mode.name, mode.sql, args, mode.work, directoryPending, 1)
			miss := slices.Clone(args)
			miss[7] = bytes.Repeat([]byte{0x73}, 32)
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/"+mode.name+"-wrong-contract", mode.sql, miss, mode.work, nil, 0)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/directory-cas", updateProviderDeletionSCIMOrganizationConsumerSQL, update, true, nil, 1)
		miss := slices.Clone(update)
		miss[3] = bytes.Repeat([]byte{0x74}, 32)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/directory-cas-wrong-contract", updateProviderDeletionSCIMOrganizationConsumerSQL, miss, true, nil, 0)
	}
	t.Log("incremental SSO work: indexed current scim consumer read/lock, bounded catalog guard and one contract/state CAS; existing donor inventory/settlement measurements are reused; no production, signature or complete-command latency claim")
}

func measureProviderDeletionSCIMProofGuard(t *testing.T, ctx context.Context, tx pgx.Tx, name, statement string, want bool) {
	t.Helper()
	query := func(sql string) pgx.Rows {
		return pgx.RowsFromResultReader(pgtype.NewMap(), tx.Conn().PgConn().ExecParams(ctx, sql, nil, nil, nil, nil))
	}
	wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement), pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("explain actual physical SCIM proof guard", name, err)
	}
	var report []struct{ Plan enforcementMutationQueryPlan }
	if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
		t.Fatal("decode physical guard plan", name, err)
	}
	var inspect func(enforcementMutationQueryPlan)
	inspect = func(p enforcementMutationQueryPlan) {
		if p.Rows*p.Loops > 1024 || p.Filtered*p.Loops > 1024 || p.SharedHit+p.SharedRead > 1024 || p.TempRead != 0 || p.TempWritten != 0 {
			t.Fatal("proof guard exceeded small catalog precondition work", name, p)
		}
		if p.Relation == "provider_deletion_consumers" {
			t.Fatal("proof guard scanned retained consumer data", name)
		}
		for _, child := range p.Plans {
			inspect(child)
		}
	}
	inspect(report[0].Plan)
	t.Logf("query=%s actual SQL=%s; no parameters, native Work extended protocol; plan=%s", name, statement, wire)
	for range 5 {
		started := time.Now()
		got, err := pgx.CollectExactlyOneRow(query(statement), pgx.RowTo[bool])
		if err != nil || got != want {
			t.Fatal("original validated guard or SCIM proof-column admission changed", name, got, want, err)
		}
		t.Logf("query=%s guarded=%v warm-native=%s; excludes setup/EXPLAIN/commit", name, got, time.Since(started))
	}
}
