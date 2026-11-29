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
		ProviderDeletionSessionConsumerMigrationSource{Version: 413, ValidationVersion: 414},
		ProviderDeletionSessionCacheConsumerMigrationSource{Version: 415, ValidationVersion: 416},
		ProviderDeletionAuditConsumerMigrationSource{Version: 417, ValidationVersion: 418},
		ProviderDeletionOrganizationConsumerMigrationSource{Version: 419, ValidationVersion: 420},
		ProviderDeletionAuthorizationConsumerMigrationSource{Version: 421, ValidationVersion: 422},
		ProviderDeletionSCIMConsumerMigrationSource{Version: 423, ValidationVersion: 424},
		ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 425, ValidationVersion: 426},
		ProviderDeletionSSOConsumerMigrationSource{Version: 427, ValidationVersion: 428},
		ProviderDeletionAuthorizationCacheConsumerMigrationSource{Version: 429, ValidationVersion: 430},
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
		`INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('oidc-credential-cost-retirement-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider-deletion.retire-oidc-credential',sha256(convert_to('oidc-credential-cost-retirement-claim-'||n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,20000) n`,
		`INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT substring(sha256(convert_to('oidc-credential-cost-retirement-'||n::text,'UTF8')) FROM 1 FOR 16),
 CASE WHEN n<=16000 THEN $1::text ELSE 'oidc-credential-cost-cold-'||(1+(n-16001)%100)::text END,
 'identity.sso.provider-deletion.retire-oidc-credential','committed',1,1,decode(repeat('32',16),'hex'),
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
	var installed, effects, commands, retirements, cascades, consumers, hot int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT count(*) FROM sso_providers.credentials),
 (SELECT count(*) FROM sso_providers.credential_effects),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.credentials-rotate' AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider-deletion.retire-oidc-credential' AND state='committed'),
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers),
 (SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1)`, tenant).Scan(&engine, &installed, &effects, &commands, &retirements, &cascades, &consumers, &hot); err != nil || installed != 20000 || effects != 20000 || commands != 20000 || retirements != 20000 || cascades != 20000 || consumers != 180000 || hot != 16000 {
		t.Fatal("inspect exact credential-retirement query population", err)
	}
	t.Logf("PostgreSQL=%s installed=%d rotation-effects=%d committed-rotations=%d simulated-retirements=%d cascades=%d consumers=%d; hot-tenant=%d, 100 cold tenants with 40 scopes each; 2048-byte synthetic envelopes; real migrations/FKs/CHECKs, normal planner and refreshed statistics; isolated warm serial measurements, no competing load; excludes public admission, pool acquisition and commit", engine, installed, effects, commands, retirements, cascades, consumers, hot)
	for _, guard := range []struct{ name, sql string }{
		{"sso-acknowledgement", providerDeletionSSOOIDCAcknowledgementGuardSQL},
		{"authorization-cache", providerDeletionAuthorizationCacheGuardSQL},
	} {
		var guardPlan []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+guard.sql).Scan(&guardPlan); err != nil {
			t.Fatal("explain actual validated acknowledgement catalog guard", guard.name, err)
		}
		t.Logf("%s-guard-plan=%s", guard.name, guardPlan)
		for range 5 {
			started := time.Now()
			var guarded bool
			if err := tx.QueryRow(ctx, guard.sql).Scan(&guarded); err != nil || !guarded {
				t.Fatal("actual proof migration/retention guard did not admit measurement", guard.name, err)
			}
			t.Logf("%s-guard elapsed=%s; no parameters, warmed native catalog read, excludes EXPLAIN/setup", guard.name, time.Since(started))
		}
	}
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

		// Keep every prior retirement measurement intact. Only this scope's
		// installed row is absent during the new acknowledgement measurements;
		// rollback restores it and the pending consumer before the next scope.
		if _, err := tx.Exec(ctx, "SAVEPOINT oidc_sso_acknowledgement_scope"); err != nil {
			t.Fatal(err)
		}
		changed, err := tx.Exec(ctx, retireInstalledProviderOIDCCredentialSQL, append(slices.Clone(key), digest[:])...)
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("represent selected retired custody inside rollback-only acknowledgement fixture", err)
		}
		retirement := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-retirement-%d", scope.number))
		proof := append(slices.Clone(args), retirement[:16])
		pending := []any{fmt.Sprintf("%x", event[:]), "pending", nil, nil, nil, nil, nil}
		foreignNumber := 16000
		if scope.name == "dense" {
			foreignNumber = 19901
		}
		foreignRetirement := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-retirement-%d", foreignNumber))
		for _, mode := range []struct {
			name, sql string
			work      bool
			want      []any
		}{
			{"event-preparation", `SELECT c.trigger_event_id` + providerDeletionSSOOIDCProofScopeSQL, false, []any{fmt.Sprintf("%x", event[:])}},
			{"pending-read", selectProviderDeletionSSOOIDCAcknowledgementSQL, false, pending},
			{"pending-locked-work", lockProviderDeletionSSOOIDCAcknowledgementSQL, true, pending},
		} {
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/sso-ack/"+mode.name, mode.sql, proof, mode.work, mode.want, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"scope-miss", 1, "oidc-credential-cost-absent"},
				{"retirement-absent", 10, bytes.Repeat([]byte{0x77}, 16)},
				{"foreign-retirement-tenant", 10, foreignRetirement[:16]},
			} {
				miss := slices.Clone(proof)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/sso-ack/"+mode.name+"/"+mismatch.name, mode.sql, miss, mode.work, nil, 0)
			}
		}
		var consumerBefore []byte
		const consumerScopeSnapshot = `SELECT jsonb_agg(to_jsonb(u) ORDER BY consumer_id)
 FROM sso_providers.provider_deletion_consumers u WHERE cascade_id=$1 AND generation=1`
		if err := tx.QueryRow(ctx, consumerScopeSnapshot, cascade[:16]).Scan(&consumerBefore); err != nil {
			t.Fatal("retain exact nine-consumer predecessor before acknowledgement update samples", err)
		}
		application := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-sso-application-%d", scope.number))
		var at time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		wire := bytes.Repeat([]byte{0x71}, 375)
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], application[:16], at, int64(7), wire, retirement[:16]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/sso-ack/update", updateProviderDeletionSSOOIDCAcknowledgementSQL, update, true, nil, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"cascade-miss", 0, bytes.Repeat([]byte{0x78}, 16)},
			{"contract-miss", 3, bytes.Repeat([]byte{0x79}, 32)},
		} {
			miss := slices.Clone(update)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/sso-ack/update/"+mismatch.name, updateProviderDeletionSSOOIDCAcknowledgementSQL, miss, true, nil, 0)
		}
		var restored []byte
		if err := tx.QueryRow(ctx, consumerScopeSnapshot, cascade[:16]).Scan(&restored); err != nil || !bytes.Equal(consumerBefore, restored) {
			t.Fatal("rollback-only acknowledgement update samples changed a consumer or sibling", err)
		}
		changed, err = tx.Exec(ctx, updateProviderDeletionSSOOIDCAcknowledgementSQL, update...)
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("construct actual applied SQL row shape for retained-proof reads", err)
		}
		if err := tx.QueryRow(ctx, `SELECT applied_at FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='sso'`, cascade[:16]).Scan(&at); err != nil {
			t.Fatal(err)
		}
		applied := []any{fmt.Sprintf("%x", event[:]), "applied", application[:16], at, int64(7), wire, retirement[:16]}
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/sso-ack/applied-read", selectProviderDeletionSSOOIDCAcknowledgementSQL, proof, false, applied, 1)
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/sso-ack/applied-locked-work", lockProviderDeletionSSOOIDCAcknowledgementSQL, proof, true, applied, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/sso-ack/update/already-applied", updateProviderDeletionSSOOIDCAcknowledgementSQL, update, true, nil, 0)
		var siblings bool
		if err := tx.QueryRow(ctx, `SELECT count(*)=8 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=1 AND consumer_id<>'sso'`, cascade[:16]).Scan(&siblings); err != nil || !siblings {
			t.Fatal("applied-row cost fixture changed another admitted consumer", err)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT oidc_sso_acknowledgement_scope; RELEASE SAVEPOINT oidc_sso_acknowledgement_scope"); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, consumerScopeSnapshot, cascade[:16]).Scan(&restored); err != nil || !bytes.Equal(consumerBefore, restored) {
			t.Fatal("acknowledgement read/write fixture retained provisional proof", err)
		}

		// These are retained SQL shapes, not signed source evidence or a
		// confirmed live policy epoch. Native acceptance owns those checks.
		if _, err := tx.Exec(ctx, "SAVEPOINT authorization_cache_acknowledgement_scope"); err != nil {
			t.Fatal(err)
		}
		cacheArgs := slices.Clone(args[:8])
		cachePending := []any{fmt.Sprintf("%x", event[:]), "pending", nil, nil, nil, nil, nil, nil, nil}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"pending-read", selectProviderDeletionAuthorizationCacheSQL, false},
			{"pending-locked-work", lockProviderDeletionAuthorizationCacheSQL, true},
		} {
			measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/authorization-cache/"+mode.name, mode.sql, cacheArgs, mode.work, cachePending, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"scope-miss", 1, "oidc-credential-cost-absent"},
				{"cascade-miss", 3, bytes.Repeat([]byte{0x81}, 16)},
				{"fingerprint-miss", 7, bytes.Repeat([]byte{0x82}, 32)},
			} {
				miss := slices.Clone(cacheArgs)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/authorization-cache/"+mode.name+"/"+mismatch.name, mode.sql, miss, mode.work, nil, 0)
			}
		}
		cacheApplication := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-cache-application-%d", scope.number))
		projection := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-cache-projection-%d", scope.number))
		authorizationSource := sha256.Sum256(fmt.Appendf(nil, "oidc-credential-cost-authorization-application-%d", scope.number))
		cacheWire := bytes.Repeat([]byte{0x83}, 375)
		const epoch = "19"
		cacheUpdate := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], cacheApplication[:16], at,
			int64(7), cacheWire, projection[:], authorizationSource[:16], epoch}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/authorization-cache/update", updateProviderDeletionAuthorizationCacheSQL, cacheUpdate, true, nil, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"cascade-miss", 0, bytes.Repeat([]byte{0x84}, 16)},
			{"generation-miss", 1, "2"},
			{"fingerprint-miss", 3, bytes.Repeat([]byte{0x85}, 32)},
		} {
			miss := slices.Clone(cacheUpdate)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/authorization-cache/update/"+mismatch.name, updateProviderDeletionAuthorizationCacheSQL, miss, true, nil, 0)
		}
		if err := tx.QueryRow(ctx, consumerScopeSnapshot, cascade[:16]).Scan(&restored); err != nil || !bytes.Equal(consumerBefore, restored) {
			t.Fatal("rollback-only authorization-cache update samples changed a consumer or sibling", err)
		}
		changed, err = tx.Exec(ctx, updateProviderDeletionAuthorizationCacheSQL, cacheUpdate...)
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("construct actual applied authorization-cache SQL row shape for retained-proof reads", err)
		}
		if err := tx.QueryRow(ctx, `SELECT applied_at FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='authorization/valkey'`, cascade[:16]).Scan(&at); err != nil {
			t.Fatal(err)
		}
		cacheApplied := []any{fmt.Sprintf("%x", event[:]), "applied", cacheApplication[:16], at, int64(7), cacheWire, projection[:], authorizationSource[:16], epoch}
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/authorization-cache/applied-read", selectProviderDeletionAuthorizationCacheSQL, cacheArgs, false, cacheApplied, 1)
		measureProviderDeletionAuthorizationRead(t, ctx, tx, scope.name+"/authorization-cache/applied-locked-work", lockProviderDeletionAuthorizationCacheSQL, cacheArgs, true, cacheApplied, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/authorization-cache/update/already-applied", updateProviderDeletionAuthorizationCacheSQL, cacheUpdate, true, nil, 0)
		if err := tx.QueryRow(ctx, `SELECT count(*)=8 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=1 AND consumer_id<>'authorization/valkey'`, cascade[:16]).Scan(&siblings); err != nil || !siblings {
			t.Fatal("authorization-cache cost fixture changed another admitted consumer", err)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT authorization_cache_acknowledgement_scope; RELEASE SAVEPOINT authorization_cache_acknowledgement_scope"); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, consumerScopeSnapshot, cascade[:16]).Scan(&restored); err != nil || !bytes.Equal(consumerBefore, restored) {
			t.Fatal("authorization-cache query fixture retained provisional proof", err)
		}
	}
	var retained int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_providers.credentials`).Scan(&retained); err != nil || retained != installed {
		t.Fatal("rollback-only erasure measurement changed installed credential population", err)
	}
}
