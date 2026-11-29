//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Synthetic committed command payloads satisfy the real journal's storage
// shape solely for query measurement. Native acceptance owns authenticated
// rotation, deletion, erasure, receipt interpretation and commit recovery.
func TestNativeProviderDeletionOIDCCredentialRetirementQueryScale(t *testing.T) {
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
			t.Error("rollback credential-retirement query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, ProviderMigrationSource{Version: 320},
		ProviderUpdateMigrationSource{Version: 321}, ProviderCredentialsMigrationSource{Version: 322},
		ProviderEnableMigrationSource{Version: 323}, ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411}, ProviderDeletionAdmissionMigrationSource{Version: 412},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load actual credential-retirement query schema", err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install actual credential-retirement query schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "oidc-credential-cost-hot", "oidc-credential-cost-provider"
	for _, statement := range []string{
		`INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,protocol,deletion_cascade_id)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'oidc-credential-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'oidc-credential-cost-provider',sha256(convert_to('oidc-credential-cost-issuer-'||n::text,'UTF8')),
 decode('01','hex'),1,1,3,decode('01','hex'),1,'oidc',
 substring(sha256(convert_to('oidc-credential-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16)
 FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'oidc-credential-cost-deletion-'||n::text,
 CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'oidc-credential-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'oidc-credential-cost-provider',decode('01','hex'),sha256(convert_to('oidc-credential-cost-effect-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('oidc-credential-cost-rotation-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider.credentials-rotate',sha256(convert_to('oidc-credential-cost-claim-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT substring(sha256(convert_to('oidc-credential-cost-rotation-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider.credentials-rotate','committed',1,1,decode(repeat('31',16),'hex'),
 statement_timestamp()+interval '1 second',statement_timestamp(),statement_timestamp(),statement_timestamp(),
 1,'committed',decode('01','hex'),statement_timestamp() FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.credential_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT translate(rtrim(encode(substring(sha256(convert_to('oidc-credential-cost-rotation-'||n::text,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_'),
 CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'oidc-credential-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'oidc-credential-cost-provider',decode('01','hex'),sha256(convert_to('oidc-credential-cost-rotation-effect-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.credentials
 (tenant_id,organization_id,provider_id,generation,provider_version,envelope,credential_context)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'oidc-credential-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 'oidc-credential-cost-provider',1,2,
 decode(repeat(encode(sha256(convert_to('oidc-credential-cost-envelope-'||n::text,'UTF8')),'hex'),64),'hex'),decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
 trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('oidc-credential-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'oidc-credential-cost-deletion-'||n::text,'identity-lifecycle-consumers-v1',3,2,
 encode(sha256(convert_to('oidc-credential-cost-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending' FROM generate_series(1,20000) n`,
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = append(args, tenant)
		}
		if changed, err := tx.Exec(ctx, statement, args...); err != nil || changed.RowsAffected() != 20000 {
			t.Fatal("seed skewed constrained credential, rotation and deletion owners", err)
		}
	}
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("oidc-credential-cost-contract"))}
	if changed, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT c.cascade_id,c.generation,u.id,1,$1,'pending' FROM sso_providers.provider_deletion_cascades c
 CROSS JOIN unnest($2::text[]) u(id)`, contract.Fingerprint[:], providerDeletionConsumers[:]); err != nil || changed.RowsAffected() != 180000 {
		t.Fatal("retain all nine exact admitted consumers at scale", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.credentials; ANALYZE sso_providers.credential_effects;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.provider_deletion_consumers;
 ANALYZE identity.commands`); err != nil {
		t.Fatal("refresh only relevant query-relation statistics", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit synthetic constrained query corpus before measuring", err)
	}
	tx, err = conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var engine string
	var installed, effects, commands, cascades, consumers, hot int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT count(*) FROM sso_providers.credentials),
 (SELECT count(*) FROM sso_providers.credential_effects),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.credentials-rotate' AND state='committed'),
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers),
 (SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1)`, tenant).Scan(&engine, &installed, &effects, &commands, &cascades, &consumers, &hot); err != nil || installed != 20000 || effects != 20000 || commands != 20000 || cascades != 20000 || consumers != 180000 || hot != 16000 {
		t.Fatal("inspect exact credential-retirement query population", err)
	}
	t.Logf("PostgreSQL=%s installed=%d rotation-effects=%d committed-rotations=%d cascades=%d consumers=%d; hot-tenant=%d, 100 cold tenants with 40 scopes each; 2048-byte synthetic envelopes; real migrations/FKs/CHECKs, normal planner and refreshed statistics; isolated warm serial measurements, no competing load; excludes public admission, pool acquisition and commit", engine, installed, effects, commands, cascades, consumers, hot)
	for _, scope := range []struct {
		name, tenant, organization string
		number                     int
	}{
		{"dense", tenant, "oidc-credential-cost-org-16000", 16000},
		{"sparse", "oidc-credential-cost-cold-1", "oidc-credential-cost-org-40", 19901},
	} {
		cascade := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-cascade-%d", scope.number))
		rotation := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-rotation-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-event-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:], rotation[:16], base64.RawURLEncoding.EncodeToString(rotation[:16])}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"raw", selectProviderOIDCCredentialRetirementSQL, false},
			{"locked-work", lockProviderOIDCCredentialRetirementSQL, true},
		} {
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/scope/"+mode.name, mode.sql, args, mode.work, []any{fmt.Sprintf("%x", event[:])}, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"organization-miss", 1, "oidc-credential-cost-absent"},
				{"cascade-miss", 3, bytes.Repeat([]byte{0x72}, 16)},
				{"contract-miss", 7, bytes.Repeat([]byte{0x73}, 32)},
				{"rotation-journal-miss", 8, bytes.Repeat([]byte{0x74}, 16)},
				{"rotation-effect-miss", 9, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x75}, 16))},
			} {
				missing := slices.Clone(args)
				missing[mismatch.index] = mismatch.value
				measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/scope/"+mode.name+"/"+mismatch.name, mode.sql, missing, mode.work, nil, 0)
			}
		}
		key := slices.Clone(args[:3])
		envelope := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-envelope-%d", scope.number))
		digest := sha256.Sum256(bytes.Repeat(envelope[:], 64))
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/installed-lock", lockInstalledProviderOIDCCredentialSQL, key, true, []any{digest[:]}, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/erase", retireInstalledProviderOIDCCredentialSQL, append(slices.Clone(key), digest[:]), true, nil, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/any-installed", selectAnyInstalledProviderOIDCCredentialSQL, key, true, []any{true}, 1)
		missing := slices.Clone(key)
		missing[1] = "oidc-credential-cost-absent"
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/installed-lock/miss", lockInstalledProviderOIDCCredentialSQL, missing, true, nil, 0)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/erase/scope-miss", retireInstalledProviderOIDCCredentialSQL, append(slices.Clone(missing), digest[:]), true, nil, 0)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/erase/digest-miss", retireInstalledProviderOIDCCredentialSQL, append(slices.Clone(key), bytes.Repeat([]byte{0x76}, 32)), true, nil, 0)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/any-installed/miss", selectAnyInstalledProviderOIDCCredentialSQL, missing, true, []any{false}, 1)
	}
	var retained int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_providers.credentials`).Scan(&retained); err != nil || retained != installed {
		t.Fatal("rollback-only erasure measurement changed installed credential population", err)
	}
}
