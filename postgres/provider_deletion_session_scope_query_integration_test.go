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

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// This measures the new scope read and its transaction-locked form, not the
// original issuance observation, protected admission, revocation or commit.
func TestNativeProviderDeletionSessionScopeQueryScale(t *testing.T) {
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
	const tenant, provider, user = "session-scope-hot", "session-scope-provider", "session-scope-user"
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
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n=0 THEN $1::text ELSE 'session-scope-cold-'||n::text END,$2,'active',1
 FROM generate_series(0,100) n`, tenant, user); err != nil || tag.RowsAffected() != 101 {
		t.Fatal("seed native account user owners", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'session-scope-cold-'||(1+(n-16001)%100)::text END,$2,
 'session-scope-credential-'||n::text,3,'sso',2,false FROM generate_series(1,20000) n`, tenant, user); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed retained disabled provider credentials", err)
	}
	if tag, err := tx.Exec(ctx, `WITH population AS (
 SELECT tenant_id,user_id,'session-scope-account-'||substring(credential_id FROM '[0-9]+$') AS account_id,
 CASE credential_id WHEN 'session-scope-credential-16000' THEN $1::text
 WHEN 'session-scope-credential-19901' THEN $2::text ELSE 'session-scope-other' END AS provider,
 'urn:example:session-scope'::text AS issuer,credential_id::text AS subject FROM identity.credential_references)
 INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT tenant_id,user_id,account_id,provider,issuer,subject,
 sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),
 2,2,false FROM population`, scopes[0].namespace, scopes[1].namespace); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed retained unlinked accounts with real namespace commitments", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 SELECT tenant_id,user_id,credential_id,'session-scope-account-'||substring(credential_id FROM '[0-9]+$')
 FROM identity.credential_references`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed actual credential/account foreign-key edges", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.provider_deletion_consumers;
 ANALYZE identity.credential_references; ANALYZE identity.accounts; ANALYZE identity.account_credentials;
 SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense, sparse int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id=$1),
 count(*) FILTER(WHERE tenant_id='session-scope-cold-1'),
 (SELECT jsonb_agg(jsonb_build_object('schema',n.nspname,'table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY n.nspname,c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE ((n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','provider_deletion_consumers'))
 OR (n.nspname='identity' AND c.relname IN ('accounts','account_credentials','credential_references'))) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('schema',n.nspname,'table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY n.nspname,c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE (n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','provider_deletion_consumers'))
 OR (n.nspname='identity' AND c.relname IN ('accounts','account_credentials','credential_references')))
 FROM identity.accounts`, tenant).Scan(&engine, &total, &dense, &sparse, &columns, &indexes); err != nil || total != 20000 || dense != 16000 || sparse != 40 {
		t.Fatal("inspect representative retained account distribution", total, dense, sparse, err)
	}
	t.Logf("PostgreSQL=%s; 20000 providers/effects/cascades/accounts/credential edges, 180000 consumer rows; dense tenant/user=%d, 100 sparse tenants=%d each; actual-column-types=%s actual-indexes=%s; normal planner, refreshed statistics, isolated warmed data, no competing load", engine, dense, sparse, columns, indexes)
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		phase := providerDeletionSessionPhase{service: &ProviderService{updateOrganization: scope.organization},
			original: session.SessionSpec{TenantID: identity.TenantID(scope.tenant), UserID: identity.UserID(user)},
			provider: sso.ProviderID(provider), rawCascade: cascade[:16], generation: 1, protocol: providerProtocolSAML,
			namespace: scope.namespace, contract: contract}
		phase.original.Authentication.CredentialID = fmt.Sprintf("session-scope-credential-%d", scope.number)
		phase.original.Authentication.CredentialVersion = 1
		inventory := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:], ProviderDeletionSessionSP.index()}
		measureProviderDeletionInventoryScope(t, ctx, tx, scope.name+"/ready", inventory, true, true)
		missingIndex := slices.Clone(inventory)
		missingIndex[8] = "sso_providers.inventory_index_not_installed"
		measureProviderDeletionInventoryScope(t, ctx, tx, scope.name+"/missing-index", missingIndex, true, false)
		exactObservation := slices.Clone(inventory)
		exactObservation[8] = nil // exact source reads use their native point keys
		measureProviderDeletionInventoryScope(t, ctx, tx, scope.name+"/exact-observation", exactObservation, true, false)
		wrongManifest := slices.Clone(inventory)
		wrongManifest[7] = bytes.Repeat([]byte{0x78}, 32)
		measureProviderDeletionInventoryScope(t, ctx, tx, scope.name+"/manifest-miss", wrongManifest, false, false)
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{{"preflight", providerDeletionSessionScopeSQL, false}, {"work-locked", providerDeletionSessionScopeSQL + " FOR SHARE OF p,c,u,m,k,a", true}} {
			args := phase.scopeArgs()
			measureProviderDeletionSessionScope(t, ctx, tx, scope.name+"/"+mode.name+"/retained-hit", mode.sql, args, mode.work, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"tenant", 0, "session-scope-absent"}, {"organization", 1, "session-scope-absent"}, {"provider", 2, "session-scope-absent"},
				{"cascade", 3, bytes.Repeat([]byte{0x77}, 16)}, {"generation", 4, "2"}, {"protocol", 5, "oidc"},
				{"manifest-contract-version", 6, int64(2)}, {"manifest-contract-fingerprint", 7, bytes.Repeat([]byte{0x78}, 32)},
				{"user", 8, "session-scope-absent"}, {"credential", 9, "session-scope-absent"},
				{"credential-version-behind", 10, "3"}, {"wrong-provider-namespace", 11, "session-scope-other"},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionSessionScope(t, ctx, tx, scope.name+"/"+mode.name+"/"+mismatch.name, mode.sql, miss, mode.work, 0)
			}
			if _, err := tx.Exec(ctx, "SAVEPOINT session_scope_missing_manifest"); err != nil {
				t.Fatal(err)
			}
			if tag, err := tx.Exec(ctx, `DELETE FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session'`, cascade[:16]); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("remove only the measured manifest's session contract", err)
			}
			measureProviderDeletionSessionScope(t, ctx, tx, scope.name+"/"+mode.name+"/missing-session-consumer", mode.sql, args, mode.work, 0)
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_scope_missing_manifest; RELEASE SAVEPOINT session_scope_missing_manifest"); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Populate after the scope cases: those cases remove a consumer temporarily,
	// whereas settlement rows deliberately retain their exact consumer owner.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		statement string
		rows      int64
	}{
		{`INSERT INTO sso_providers.provider_deletion_session_progress
 (cascade_id,generation,stream,revision,after_source,settled_count,exhausted,last_command_id)
 SELECT substring(sha256(convert_to('session-scope-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,stream,7,
 translate(rtrim(encode(substring(sha256(convert_to('session-settlement-source-'||n::text,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_'),
 n,n%2=0,substring(sha256(convert_to('session-settlement-checkpoint-'||n::text,'UTF8')) FROM 1 FOR 16)
 FROM generate_series(1,20000) n CROSS JOIN (VALUES(1),(2)) streams(stream)`, 40000},
		{`INSERT INTO sso_providers.provider_deletion_session_revocation_links
 (cascade_id,generation,issuance_command_id,revocation_command_id)
 SELECT substring(sha256(convert_to('session-scope-cascade-'||
 CASE WHEN n<=16000 THEN 16000 ELSE 19901+(n-16001)%100 END::text,'UTF8')) FROM 1 FOR 16),1,
 substring(sha256(convert_to('session-settlement-issuance-'||n::text,'UTF8')) FROM 1 FOR 16),
 substring(sha256(convert_to('session-settlement-revocation-'||n::text,'UTF8')) FROM 1 FOR 16)
 FROM generate_series(1,20000) n`, 20000},
	} {
		if tag, err := tx.Exec(ctx, fixture.statement); err != nil || tag.RowsAffected() != fixture.rows {
			t.Fatal("seed retained settlement progress and native revocation links", err)
		}
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.provider_deletion_session_progress;
 ANALYZE sso_providers.provider_deletion_session_revocation_links; SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal("refresh populated settlement statistics", err)
	}
	var progressRows, linkRows, denseLinks, sparseLinks int
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM sso_providers.provider_deletion_session_progress),
 (SELECT count(*) FROM sso_providers.provider_deletion_session_revocation_links),
 (SELECT count(*) FROM sso_providers.provider_deletion_session_revocation_links
 WHERE cascade_id=substring(sha256(convert_to('session-scope-cascade-16000','UTF8')) FROM 1 FOR 16)),
 (SELECT count(*) FROM sso_providers.provider_deletion_session_revocation_links
 WHERE cascade_id=substring(sha256(convert_to('session-scope-cascade-19901','UTF8')) FROM 1 FOR 16)),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('provider_deletion_session_progress','provider_deletion_session_revocation_links')
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('provider_deletion_session_progress','provider_deletion_session_revocation_links'))`).
		Scan(&progressRows, &linkRows, &denseLinks, &sparseLinks, &columns, &indexes); err != nil || progressRows != 40000 || linkRows != 20000 || denseLinks != 16000 || sparseLinks != 40 {
		t.Fatal("inspect populated settlement tables", progressRows, linkRows, denseLinks, sparseLinks, err)
	}
	t.Logf("settlement PostgreSQL=%s; progress=%d across both native streams and all 20000 cascade owners; links=%d with %d issuances in the dense cascade and 100x%d in sparse cascades; actual-column-types=%s actual-indexes=%s; normal planner, refreshed statistics, isolated warmed data, no competing load", engine, progressRows, linkRows, denseLinks, sparseLinks, columns, indexes)
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		source := sha256.Sum256(fmt.Appendf(nil, "session-settlement-source-%d", scope.number))
		issuance := sha256.Sum256(fmt.Appendf(nil, "session-settlement-issuance-%d", scope.number))
		revocation := sha256.Sum256(fmt.Appendf(nil, "session-settlement-revocation-%d", scope.number))
		for _, stream := range []ProviderDeletionSessionSource{ProviderDeletionSessionSP, ProviderDeletionSessionIDP} {
			args := []any{cascade[:16], "1", int16(stream)}
			name := fmt.Sprintf("%s/progress/stream-%d", scope.name, stream)
			want := []any{int64(7), base64.RawURLEncoding.EncodeToString(source[:16]), int64(scope.number), scope.number%2 == 0}
			measureProviderDeletionSettlementStatement(t, ctx, tx, name+"/retained-hit", readProviderDeletionSessionSettlementSQL, args, false, want, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"missing-cascade", 0, bytes.Repeat([]byte{0x77}, 16)},
				{"nonmatching-generation", 1, "2"},
				{"nonmatching-stream", 2, int16(3)},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionSettlementStatement(t, ctx, tx, name+"/"+mismatch.name, readProviderDeletionSessionSettlementSQL, miss, false, nil, 0)
			}
		}
		args := []any{cascade[:16], "1", issuance[:16]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/link/retained-hit", readProviderDeletionSessionRevocationLinkSQL, args, false, []any{revocation[:16]}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"missing-cascade", 0, bytes.Repeat([]byte{0x77}, 16)},
			{"nonmatching-generation", 1, "2"},
			{"nonmatching-issuance", 2, bytes.Repeat([]byte{0x78}, 16)},
		} {
			miss := slices.Clone(args)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/link/"+mismatch.name, readProviderDeletionSessionRevocationLinkSQL, miss, false, nil, 0)
		}
		newIssuance := sha256.Sum256(fmt.Appendf(nil, "session-settlement-new-issuance-%d", scope.number))
		newRevocation := sha256.Sum256(fmt.Appendf(nil, "session-settlement-new-revocation-%d", scope.number))
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/link/work-insert", linkProviderDeletionSessionRevocationSQL,
			[]any{cascade[:16], "1", newIssuance[:16], newRevocation[:16]}, true, nil, 1)
		casNumber := scope.number
		if casNumber%2 == 0 {
			casNumber-- // select a populated, not-yet-exhausted predecessor
		}
		casCascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", casNumber))
		casBefore := sha256.Sum256(fmt.Appendf(nil, "session-settlement-source-%d", casNumber))
		casLast := sha256.Sum256(fmt.Appendf(nil, "session-settlement-checkpoint-%d", casNumber))
		before := base64.RawURLEncoding.EncodeToString(casBefore[:16])
		after := base64.RawURLEncoding.EncodeToString(newIssuance[:16])
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/checkpoint/recovery-lock", readProviderDeletionSessionCheckpointRecoverySQL,
			[]any{casCascade[:16], "1", int16(ProviderDeletionSessionSP)}, true,
			[]any{int64(7), before, int64(casNumber), false, casLast[:16]}, 1)
		update := []any{casCascade[:16], "1", int16(ProviderDeletionSessionSP), int64(8), after,
			int64(casNumber + 1), false, newRevocation[:16], int64(7), before, int64(casNumber)}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/checkpoint/work-cas", updateProviderDeletionSessionCheckpointSQL, update, true, nil, 1)
		stale := slices.Clone(update)
		stale[8] = int64(6)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/checkpoint/stale-cas", updateProviderDeletionSessionCheckpointSQL, stale, true, nil, 0)
		lockedScope := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:], ProviderDeletionSessionSP.index()}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/checkpoint/locked-scope", providerDeletionSessionInventoryScopeSQL+" FOR SHARE OF p,c,u", lockedScope, true, []any{providerProtocolSAML, true}, 1)
		if _, err := tx.Exec(ctx, "SAVEPOINT session_checkpoint_initial"); err != nil {
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, `DELETE FROM sso_providers.provider_deletion_session_progress
 WHERE cascade_id=$1 AND generation=1 AND stream=2`, cascade[:16]); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("select an initially empty checkpoint while retaining the consumer fixture", err)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/checkpoint/initial-insert", createProviderDeletionSessionCheckpointSQL,
			[]any{cascade[:16], "1", int16(ProviderDeletionSessionIDP), "", int64(0), true, newRevocation[:16]}, true, nil, 1)
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_checkpoint_initial; RELEASE SAVEPOINT session_checkpoint_initial"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_session_source_manifests
 (cascade_id,generation,profile_version,protocol,required_streams)
 SELECT substring(sha256(convert_to('session-scope-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,1,'saml',3
 FROM generate_series(1,20000) n WHERE n NOT IN (16000,19901)`); err != nil || tag.RowsAffected() != 19998 {
		t.Fatal("seed native source manifests while retaining exact legacy scopes", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.provider_deletion_session_source_manifests;
 SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal("refresh initially populated source manifest statistics", err)
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/source-manifest/legacy-nil", readProviderDeletionSessionSourceManifestSQL,
			args, false, []any{providerProtocolSAML, nil, nil, nil}, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/source-manifest/work-insert", insertProviderDeletionSessionSourceManifestSQL,
			[]any{cascade[:16], providerProtocolSAML, int16(3)}, true, nil, 1)
		if tag, err := tx.Exec(ctx, insertProviderDeletionSessionSourceManifestSQL, cascade[:16], providerProtocolSAML, int16(3)); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("populate the previously measured legacy source manifest", scope.name, err)
		}
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.provider_deletion_session_source_manifests"); err != nil {
		t.Fatal("refresh fully populated source manifest statistics", err)
	}
	var sourceManifests int
	if err := tx.QueryRow(ctx, `SELECT count(*),
 (SELECT jsonb_agg(jsonb_build_object('column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY a.attnum)
 FROM pg_attribute a WHERE a.attrelid='sso_providers.provider_deletion_session_source_manifests'::regclass
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY i.indexrelid)
 FROM pg_index i WHERE i.indrelid='sso_providers.provider_deletion_session_source_manifests'::regclass)
 FROM sso_providers.provider_deletion_session_source_manifests`).Scan(&sourceManifests, &columns, &indexes); err != nil || sourceManifests != 20000 {
		t.Fatal("inspect populated native source manifest storage", sourceManifests, err)
	}
	t.Logf("source-manifest PostgreSQL=%s; manifests=%d across all existing dense/sparse cascade owners; actual-column-types=%s actual-indexes=%s; normal planner, refreshed statistics, isolated warmed data, no competing load", engine, sourceManifests, columns, indexes)
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/source-manifest/retained-hit", readProviderDeletionSessionSourceManifestSQL,
			args, false, []any{providerProtocolSAML, int16(1), providerProtocolSAML, int16(3)}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"tenant", 0, "session-scope-absent"}, {"organization", 1, "session-scope-absent"}, {"provider", 2, "session-scope-absent"},
			{"missing-cascade", 3, bytes.Repeat([]byte{0x77}, 16)}, {"nonmatching-generation", 4, "2"},
			{"nonmatching-trigger", 5, "enterprise_provider.deleted.v1"}, {"consumer-contract-version", 6, int64(2)},
			{"consumer-contract-fingerprint", 7, bytes.Repeat([]byte{0x78}, 32)},
		} {
			miss := slices.Clone(args)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/source-manifest/"+mismatch.name, readProviderDeletionSessionSourceManifestSQL,
				miss, false, nil, 0)
		}
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/acknowledgement/owner-lock", lockProviderDeletionSessionAcknowledgementOwnerSQL,
			args, true, []any{providerProtocolSAML, fmt.Sprintf("%x", event), int16(1)}, 1)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/acknowledgement/post-command-owner", selectProviderDeletionSessionAcknowledgementOwnerSQL,
			[]any{cascade[:16], "1", providerDeletionRequested}, false, []any{fmt.Sprintf("%x", event), int64(contract.Version)}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"nonmatching-generation", 4, "2"}, {"consumer-contract-version", 6, int64(2)},
			{"consumer-contract-fingerprint", 7, bytes.Repeat([]byte{0x78}, 32)},
		} {
			miss := slices.Clone(args)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/acknowledgement/owner-lock/"+mismatch.name,
				lockProviderDeletionSessionAcknowledgementOwnerSQL, miss, true, nil, 0)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/acknowledgement/manifest-lock", lockProviderDeletionSessionAcknowledgementManifestSQL,
			[]any{cascade[:16], "1"}, true, []any{int16(1), providerProtocolSAML, int16(3)}, 1)
		source := sha256.Sum256(fmt.Appendf(nil, "session-settlement-source-%d", scope.number))
		for _, stream := range []ProviderDeletionSessionSource{ProviderDeletionSessionSP, ProviderDeletionSessionIDP} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, fmt.Sprintf("%s/acknowledgement/progress-lock/stream-%d", scope.name, stream),
				readProviderDeletionSessionSettlementSQL+" FOR SHARE", []any{cascade[:16], "1", int16(stream)}, true,
				[]any{int64(7), base64.RawURLEncoding.EncodeToString(source[:16]), int64(scope.number), scope.number%2 == 0}, 1)
		}
	}
	// Apply after the missing-consumer cases: the owner migration retains every
	// admitted consumer and intentionally prohibits those fixture deletions.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	applicationHistory, err := (ProviderDeletionSessionConsumerMigrationSource{Version: 415, ValidationVersion: 416}).Load(ctx)
	if err != nil || len(applicationHistory) != 2 {
		t.Fatal("load both actual session consumer application migration phases", err)
	}
	for _, step := range applicationHistory {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install session consumer application on the populated owner table", err)
		}
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.provider_deletion_consumers; SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/application/owner-lock", lockProviderDeletionSessionAcknowledgementApplicationSQL,
			args, true, []any{providerProtocolSAML, fmt.Sprintf("%x", event), int16(1)}, 1)
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"ordinary", selectProviderDeletionSessionApplicationSQL, false},
			{"recovery-share", selectProviderDeletionSessionApplicationSQL + " FOR SHARE OF p,c,u,e", true},
		} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/application/"+mode.name+"/pending", mode.sql,
				args, mode.work, []any{"pending", nil, nil, nil, nil}, 1)
			wrongGeneration := slices.Clone(args)
			wrongGeneration[4] = "2"
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/application/"+mode.name+"/wrong-generation", mode.sql,
				wrongGeneration, mode.work, nil, 0)
		}
		command := sha256.Sum256(fmt.Appendf(nil, "session-application-command-%d", scope.number))
		ack := sha256.Sum256(fmt.Appendf(nil, "session-application-ack-%d", scope.number))
		digest := sha256.Sum256(fmt.Appendf(nil, "session-application-digest-%d", scope.number))
		at := time.Date(2026, time.November, 29, 12, 0, 0, 123456000, time.UTC)
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command[:16], ack[:16], digest[:], at}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/application/work-update", updateProviderDeletionSessionApplicationSQL,
			update, true, nil, 1)
		if _, err := tx.Exec(ctx, "SAVEPOINT session_application_readback"); err != nil {
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, updateProviderDeletionSessionApplicationSQL, update...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("prepare exact applied owner proof for read measurements", scope.name, err)
		}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"ordinary", selectProviderDeletionSessionApplicationSQL, false},
			{"recovery-share", selectProviderDeletionSessionApplicationSQL + " FOR SHARE OF p,c,u,e", true},
		} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/application/"+mode.name+"/applied", mode.sql,
				args, mode.work, []any{"applied", command[:16], ack[:16], digest[:], at}, 1)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_application_readback; RELEASE SAVEPOINT session_application_readback"); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		consumerArgs := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-targets/pending-consumer", selectPendingProviderDeletionSessionCacheConsumerSQL,
			consumerArgs, false, []any{true}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"generation", 1, "2"}, {"contract-version", 2, int64(2)}, {"contract-fingerprint", 3, bytes.Repeat([]byte{0x78}, 32)},
		} {
			miss := slices.Clone(consumerArgs)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-targets/pending-consumer/"+mismatch.name,
				selectPendingProviderDeletionSessionCacheConsumerSQL, miss, false, nil, 0)
		}
		var links [][2][]byte
		for n := 1; n <= 20000; n++ {
			owner := 16000
			if n > 16000 {
				owner = 19901 + (n-16001)%100
			}
			if owner != scope.number {
				continue
			}
			issuance := sha256.Sum256(fmt.Appendf(nil, "session-settlement-issuance-%d", n))
			revocation := sha256.Sum256(fmt.Appendf(nil, "session-settlement-revocation-%d", n))
			links = append(links, [2][]byte{issuance[:16], revocation[:16]})
		}
		slices.SortFunc(links, func(a, b [2][]byte) int { return bytes.Compare(a[0], b[0]) })
		cursor := len(links) / 2
		cursorArgs := []any{cascade[:16], "1", links[cursor][0]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-targets/exact-cursor", providerDeletionSessionCacheRevocationCursorSQL,
			cursorArgs, false, []any{links[cursor][0], links[cursor][1]}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"generation", 1, "2"}, {"issuance", 2, bytes.Repeat([]byte{0x78}, 16)},
		} {
			miss := slices.Clone(cursorArgs)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-targets/exact-cursor/"+mismatch.name,
				providerDeletionSessionCacheRevocationCursorSQL, miss, false, nil, 0)
		}
		measureProviderDeletionSessionCacheLinkPage(t, ctx, tx, scope.name+"/cache-targets/first-page", providerDeletionSessionCacheRevocationFirstPageSQL,
			[]any{cascade[:16], "1", int32(65)}, links[:min(65, len(links))])
		measureProviderDeletionSessionCacheLinkPage(t, ctx, tx, scope.name+"/cache-targets/first-page/generation-miss", providerDeletionSessionCacheRevocationFirstPageSQL,
			[]any{cascade[:16], "2", int32(65)}, nil)
		measureProviderDeletionSessionCacheLinkPage(t, ctx, tx, scope.name+"/cache-targets/after-page", providerDeletionSessionCacheRevocationAfterPageSQL,
			[]any{cascade[:16], "1", links[cursor][0], int32(65)}, links[cursor+1:min(cursor+66, len(links))])
		measureProviderDeletionSessionCacheLinkPage(t, ctx, tx, scope.name+"/cache-targets/after-page/exhausted", providerDeletionSessionCacheRevocationAfterPageSQL,
			[]any{cascade[:16], "1", links[len(links)-1][0], int32(65)}, nil)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	cacheHistory, err := (ProviderDeletionSessionCacheProgressMigrationSource{Version: 417}).Load(ctx)
	if err != nil || len(cacheHistory) != 1 {
		t.Fatal("load actual native cache-progress history", err)
	}
	if _, err := tx.Exec(ctx, cacheHistory[0].UpSQL()); err != nil {
		t.Fatal("install native cache-progress storage", err)
	}
	projection := sha256.Sum256([]byte("session-cache-projection-v1"))
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_session_cache_progress
 (cascade_id,generation,projection_digest,session_ack_digest,revision,after_issuance,invalidated_count,exhausted,last_command_id)
 SELECT substring(sha256(convert_to('session-scope-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,$1,
 sha256(convert_to('session-application-digest-'||n::text,'UTF8')),1,NULL,0,true,
 substring(sha256(convert_to('session-cache-progress-command-'||n::text,'UTF8')) FROM 1 FOR 16)
 FROM generate_series(1,20000) n WHERE n NOT IN (16000,19901)`, projection[:]); err != nil || tag.RowsAffected() != 19998 {
		t.Fatal("seed representative native empty cache checkpoints", err)
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.provider_deletion_session_cache_progress; SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	cacheCursors := make([][2][]byte, len(scopes))
	for i, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		application := sha256.Sum256(fmt.Appendf(nil, "session-application-command-%d", scope.number))
		ack := sha256.Sum256(fmt.Appendf(nil, "session-application-ack-%d", scope.number))
		digest := sha256.Sum256(fmt.Appendf(nil, "session-application-digest-%d", scope.number))
		at := time.Date(2026, time.November, 29, 12, 0, 0, 123456000, time.UTC)
		if tag, err := tx.Exec(ctx, updateProviderDeletionSessionApplicationSQL, cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:],
			application[:16], ack[:16], digest[:], at); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("retain exact applied session proof before cache checkpoint measurements", scope.name, err)
		}
		step := 1
		if scope.number > 16000 {
			step = 100
		}
		before := sha256.Sum256(fmt.Appendf(nil, "session-settlement-issuance-%d", scope.number-step))
		after := sha256.Sum256(fmt.Appendf(nil, "session-settlement-issuance-%d", scope.number))
		cacheCursors[i] = [2][]byte{before[:16], after[:16]}
		if bytes.Compare(before[:16], after[:16]) > 0 {
			cacheCursors[i] = [2][]byte{after[:16], before[:16]}
		}
		command := sha256.Sum256(fmt.Appendf(nil, "session-cache-progress-command-%d", scope.number))
		create := []any{cascade[:16], "1", projection[:], digest[:], []byte(nil), int64(0), true, command[:16]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/create-null-cursor", createProviderDeletionSessionCacheProgressSQL,
			create, true, nil, 1)
		create[4], create[5], create[6] = cacheCursors[i][0], int64(1), false
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/create-linked-cursor", createProviderDeletionSessionCacheProgressSQL,
			create, true, nil, 1)
		if tag, err := tx.Exec(ctx, createProviderDeletionSessionCacheProgressSQL, create...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("populate the selected exact linked cache checkpoint", scope.name, err)
		}
	}
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.provider_deletion_session_cache_progress"); err != nil {
		t.Fatal(err)
	}
	var cacheRows int
	if err := tx.QueryRow(ctx, `SELECT count(*),
 (SELECT jsonb_agg(jsonb_build_object('column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY a.attnum)
 FROM pg_attribute a WHERE a.attrelid='sso_providers.provider_deletion_session_cache_progress'::regclass AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY i.indexrelid)
 FROM pg_index i WHERE i.indrelid='sso_providers.provider_deletion_session_cache_progress'::regclass)
 FROM sso_providers.provider_deletion_session_cache_progress`).Scan(&cacheRows, &columns, &indexes); err != nil || cacheRows != 20000 {
		t.Fatal("inspect populated cache checkpoint storage", cacheRows, err)
	}
	t.Logf("cache-progress PostgreSQL=%s; progress=%d on the existing dense/sparse owner corpus; actual-column-types=%s actual-indexes=%s; normal planner, refreshed statistics, isolated warmed data, no competing load", engine, cacheRows, columns, indexes)
	for i, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		digest := sha256.Sum256(fmt.Appendf(nil, "session-application-digest-%d", scope.number))
		command := sha256.Sum256(fmt.Appendf(nil, "session-cache-progress-command-%d", scope.number))
		locked := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:], digest[:], int64(contract.Version), contract.Fingerprint[:]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/locked-scope", lockProviderDeletionSessionCacheCheckpointScopeSQL,
			locked, true, []any{true}, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"generation", 4, "2"}, {"session-ack-digest", 8, bytes.Repeat([]byte{0x78}, 32)}, {"cache-contract", 9, int64(2)},
		} {
			miss := slices.Clone(locked)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/locked-scope/"+mismatch.name,
				lockProviderDeletionSessionCacheCheckpointScopeSQL, miss, true, nil, 0)
		}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"ordinary", selectProviderDeletionSessionCacheProgressSQL, false},
			{"recovery-share", selectProviderDeletionSessionCacheProgressSQL + " FOR SHARE", true},
		} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/"+mode.name, mode.sql,
				[]any{cascade[:16], "1"}, mode.work, []any{projection[:], digest[:], int64(1), cacheCursors[i][0], int64(1), false, command[:16]}, 1)
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/"+mode.name+"/generation-miss", mode.sql,
				[]any{cascade[:16], "2"}, mode.work, nil, 0)
		}
		create := []any{cascade[:16], "1", projection[:], digest[:], cacheCursors[i][0], int64(1), false, command[:16]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/create-conflict", createProviderDeletionSessionCacheProgressSQL,
			create, true, nil, 0)
		nextCommand := sha256.Sum256(fmt.Appendf(nil, "session-cache-progress-next-%d", scope.number))
		update := []any{cascade[:16], "1", projection[:], digest[:], int64(2), cacheCursors[i][1], int64(2), false,
			nextCommand[:16], int64(1), cacheCursors[i][0], int64(1)}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/update-linked-cursor", updateProviderDeletionSessionCacheProgressSQL,
			update, true, nil, 1)
		terminal := slices.Clone(update)
		terminal[5], terminal[6], terminal[7] = cacheCursors[i][0], int64(1), true
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/exhaust-same-cursor", updateProviderDeletionSessionCacheProgressSQL,
			terminal, true, nil, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"stale-revision", 9, int64(0)}, {"projection", 2, bytes.Repeat([]byte{0x78}, 32)},
			{"session-ack-digest", 3, bytes.Repeat([]byte{0x78}, 32)}, {"null-old-cursor", 10, []byte(nil)}, {"old-count", 11, int64(0)},
		} {
			miss := slices.Clone(update)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-checkpoint/update/"+mismatch.name,
				updateProviderDeletionSessionCacheProgressSQL, miss, true, nil, 0)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	closureHistory, err := (ProviderDeletionSessionCacheConsumerMigrationSource{Version: 418, ValidationVersion: 419}).Load(ctx)
	if err != nil || len(closureHistory) != 2 {
		t.Fatal("load actual cache consumer closure history", err)
	}
	for _, step := range closureHistory {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install cache consumer closure on populated native owners", err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	for i, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		digest := sha256.Sum256(fmt.Appendf(nil, "session-application-digest-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:], digest[:], int64(contract.Version), contract.Fingerprint[:], projection[:]}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/partial-progress", selectProviderDeletionSessionCacheConsumerApplicationSQL,
			args, false, nil, 0)
		checkpoint := sha256.Sum256(fmt.Appendf(nil, "session-cache-closure-checkpoint-%d", scope.number))
		if tag, err := tx.Exec(ctx, updateProviderDeletionSessionCacheProgressSQL, cascade[:16], "1", projection[:], digest[:], int64(2),
			cacheCursors[i][0], int64(1), true, checkpoint[:16], int64(1), cacheCursors[i][0], int64(1)); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("prepare the exact exhausted cache checkpoint", scope.name, err)
		}
		modes := []struct {
			name, sql string
			work      bool
		}{
			{"open", selectProviderDeletionSessionCacheConsumerApplicationSQL, false},
			{"lock", lockProviderDeletionSessionCacheConsumerApplicationSQL, true},
			{"recovery", recoverProviderDeletionSessionCacheConsumerApplicationSQL, true},
		}
		for _, mode := range modes {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/"+mode.name+"/pending", mode.sql,
				args, mode.work, []any{"pending", nil, nil, nil, nil, fmt.Sprintf("%x", event), int64(2), checkpoint[:16]}, 1)
		}
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"foreign-projection", 11, bytes.Repeat([]byte{0x78}, 32)}, {"cache-contract", 9, int64(2)},
		} {
			miss := slices.Clone(args)
			miss[mismatch.index] = mismatch.value
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/open/"+mismatch.name,
				selectProviderDeletionSessionCacheConsumerApplicationSQL, miss, false, nil, 0)
		}
		command := sha256.Sum256(fmt.Appendf(nil, "session-cache-closure-application-%d", scope.number))
		at := time.Date(2026, time.November, 29, 12, 0, 0, 123456000, time.UTC)
		// Only SQL shape is measured here; native acceptance verifies canonical
		// authenticated acknowledgements independently of this synthetic corpus.
		wire := bytes.Repeat([]byte{0x42}, 375)
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command[:16], at, int64(7), wire}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/work-update", updateProviderDeletionSessionCacheConsumerApplicationSQL,
			update, true, nil, 1)
		wrongContract := slices.Clone(update)
		wrongContract[2] = int64(2)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/work-update/contract-miss", updateProviderDeletionSessionCacheConsumerApplicationSQL,
			wrongContract, true, nil, 0)
		if _, err := tx.Exec(ctx, "SAVEPOINT session_cache_closure_applied"); err != nil {
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, updateProviderDeletionSessionCacheConsumerApplicationSQL, update...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("prepare exact applied cache consumer metadata", scope.name, err)
		}
		for _, mode := range modes {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/"+mode.name+"/applied", mode.sql,
				args, mode.work, []any{"applied", command[:16], at, int64(7), wire, fmt.Sprintf("%x", event), int64(2), checkpoint[:16]}, 1)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/cache-closure/work-update/already-applied", updateProviderDeletionSessionCacheConsumerApplicationSQL,
			update, true, nil, 0)
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_cache_closure_applied; RELEASE SAVEPOINT session_cache_closure_applied"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	auditHistory, err := (ProviderDeletionAuditConsumerMigrationSource{Version: 420, ValidationVersion: 421}).Load(ctx)
	if err != nil || len(auditHistory) != 2 {
		t.Fatal("load actual audit consumer closure history", err)
	}
	for _, step := range auditHistory {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install audit consumer closure on populated native owners", err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:]}
		var requested time.Time
		if err := tx.QueryRow(ctx, `SELECT requested_at FROM sso_providers.provider_deletion_cascades
 WHERE cascade_id=$1 AND generation=1`, cascade[:16]).Scan(&requested); err != nil {
			t.Fatal("read the populated cascade's exact original timestamp", err)
		}
		// These queries preserve the synthetic effect binding verbatim; native
		// acceptance separately verifies its authenticated identity/audit proof.
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"open", selectProviderDeletionAuditOriginalSQL, false},
			{"acknowledgement-lock", lockProviderDeletionAuditOriginalSQL, true},
			{"application-lock", lockProviderDeletionAuditApplicationOriginalSQL, true},
		} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-original/"+mode.name, mode.sql,
				args, mode.work, []any{[]byte{1}, fmt.Sprintf("session-scope-command-%d", scope.number), fmt.Sprintf("%x", event), "4", requested}, 1)
		}
		modes := []struct {
			name, sql string
			work      bool
		}{
			{"open", selectProviderDeletionAuditApplicationSQL, false},
			{"recovery", recoverProviderDeletionAuditApplicationSQL, true},
		}
		for _, mode := range modes {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-application/"+mode.name+"/pending", mode.sql,
				args, mode.work, []any{"pending", nil, nil, nil, nil}, 1)
		}
		wrongScope := slices.Clone(args)
		wrongScope[1] = "session-scope-absent"
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-original/organization-miss", selectProviderDeletionAuditOriginalSQL,
			wrongScope, false, nil, 0)
		wrongContract := slices.Clone(args)
		wrongContract[6] = int64(2)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-application/contract-miss", selectProviderDeletionAuditApplicationSQL,
			wrongContract, false, nil, 0)
		command := sha256.Sum256(fmt.Appendf(nil, "audit-application-command-%d", scope.number))
		ack := sha256.Sum256(fmt.Appendf(nil, "audit-ack-command-%d", scope.number))
		digest := sha256.Sum256(fmt.Appendf(nil, "audit-ack-digest-%d", scope.number))
		at := time.Date(2026, time.November, 29, 12, 0, 0, 123456000, time.UTC)
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command[:16], ack[:16], digest[:], at}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-application/work-update", updateProviderDeletionAuditApplicationSQL,
			update, true, nil, 1)
		miss := slices.Clone(update)
		miss[2] = int64(2)
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-application/work-update/contract-miss", updateProviderDeletionAuditApplicationSQL,
			miss, true, nil, 0)
		if _, err := tx.Exec(ctx, "SAVEPOINT audit_consumer_applied"); err != nil {
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, updateProviderDeletionAuditApplicationSQL, update...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("prepare exact applied audit consumer metadata", scope.name, err)
		}
		for _, mode := range modes {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-application/"+mode.name+"/applied", mode.sql,
				args, mode.work, []any{"applied", command[:16], ack[:16], digest[:], at}, 1)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/audit-application/work-update/already-applied", updateProviderDeletionAuditApplicationSQL,
			update, true, nil, 0)
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT audit_consumer_applied; RELEASE SAVEPOINT audit_consumer_applied"); err != nil {
			t.Fatal(err)
		}
	}
	const organizationSourceSnapshotSQL = `SELECT jsonb_build_object('provider',to_jsonb(p),'cascade',to_jsonb(c),'consumer',to_jsonb(u))
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.deletion_cascade_id=$4 AND u.consumer_id='organization'`
	for _, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:]}
		var before, after []byte
		if err := tx.QueryRow(ctx, organizationSourceSnapshotSQL, args[:5]...).Scan(&before); err != nil {
			t.Fatal("snapshot exact provider, hold metadata and organization consumer", scope.name, err)
		}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"open", selectProviderDeletionOrganizationSourceSQL, false},
			{"protected-share", lockProviderDeletionOrganizationSourceSQL, true},
		} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-source/"+mode.name, mode.sql,
				args, mode.work, []any{"4", "1"}, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"organization", 1, "session-scope-absent"}, {"consumer-contract", 7, bytes.Repeat([]byte{0x78}, 32)},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-source/"+mode.name+"/"+mismatch.name,
					mode.sql, miss, mode.work, nil, 0)
			}
		}
		if err := tx.QueryRow(ctx, organizationSourceSnapshotSQL, args[:5]...).Scan(&after); err != nil || !bytes.Equal(before, after) {
			t.Fatal("organization source read changed provider mapping, hold metadata or admitted consumer", scope.name, err)
		}
		for _, mode := range []struct {
			name, sql string
			work      bool
		}{
			{"open", selectProviderDeletionSCIMSourceSQL, false},
			{"protected-share", lockProviderDeletionSCIMSourceSQL, true},
		} {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/scim-source/"+mode.name, mode.sql,
				args, mode.work, []any{"4"}, 1)
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"organization", 1, "session-scope-absent"}, {"provider", 2, "session-scope-absent"},
				{"cascade", 3, bytes.Repeat([]byte{0x65}, 16)}, {"generation", 4, "2"},
				{"consumer-contract", 7, bytes.Repeat([]byte{0x78}, 32)},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/scim-source/"+mode.name+"/"+mismatch.name,
					mode.sql, miss, mode.work, nil, 0)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'"); err != nil {
		t.Fatal(err)
	}
	organizationHistory, err := (ProviderDeletionOrganizationConsumerMigrationSource{Version: 422, ValidationVersion: 423}).Load(ctx)
	if err != nil || len(organizationHistory) != 2 {
		t.Fatal("load actual organization consumer application history", err)
	}
	for _, step := range organizationHistory {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install organization application after populated session, cache and audit predecessors", err)
		}
	}
	if err := tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('column',attname,'type',format_type(atttypid,atttypmod)) ORDER BY attnum)
 FROM pg_attribute WHERE attrelid='sso_providers.provider_deletion_consumers'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal("inspect actual organization application column types", err)
	}
	t.Logf("organization application PostgreSQL=%s; same 20000 dense/sparse cascade owners and 180000 consumer rows, predecessor indexes retained; actual-consumer-column-types=%s", engine, columns)
	if _, err := tx.Exec(ctx, "ANALYZE sso_providers.provider_deletion_consumers; SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	for i, scope := range scopes {
		cascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", scope.number))
		event := sha256.Sum256(fmt.Appendf(nil, "session-scope-event-%d", scope.number))
		command := sha256.Sum256(fmt.Appendf(nil, "organization-application-command-%d", scope.number))
		batch := sha256.Sum256(fmt.Appendf(nil, "organization-terminal-batch-%d", scope.number))
		at := time.Date(2026, time.November, 29, 12, 0, 0, 123456000, time.UTC)
		// Measure native SQL shape, not authentication of this synthetic wire;
		// owner acceptance separately verifies the real signed terminal receipt.
		wire := bytes.Repeat([]byte{0x43}, 375)
		args := []any{scope.tenant, scope.organization, provider, cascade[:16], "1", providerDeletionRequested,
			int64(contract.Version), contract.Fingerprint[:]}
		if _, err := tx.Exec(ctx, "SAVEPOINT organization_application_siblings"); err != nil {
			t.Fatal(err)
		}
		// Keep real applied session, cache and audit siblings, not just empty
		// pending rows, while organization application is measured and rolled back.
		auditAck := sha256.Sum256(fmt.Appendf(nil, "organization-sibling-audit-ack-%d", scope.number))
		auditDigest := sha256.Sum256(fmt.Appendf(nil, "organization-sibling-audit-digest-%d", scope.number))
		for _, sibling := range []struct {
			sql  string
			args []any
		}{
			{updateProviderDeletionSessionCacheConsumerApplicationSQL, []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command[:16], at, int64(7), wire}},
			{updateProviderDeletionAuditApplicationSQL, []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command[:16], auditAck[:16], auditDigest[:], at}},
		} {
			if tag, err := tx.Exec(ctx, sibling.sql, sibling.args...); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("prepare actual selected applied sibling consumer", scope.name, err)
			}
		}
		var ownerBefore, ownerAfter []byte
		if err := tx.QueryRow(ctx, organizationSourceSnapshotSQL, args[:5]...).Scan(&ownerBefore); err != nil {
			t.Fatal("snapshot organization application source owner", scope.name, err)
		}
		modes := []struct {
			name, sql string
			work      bool
		}{
			{"open", selectProviderDeletionOrganizationConsumerApplicationSQL, false},
			{"protected-lock", lockProviderDeletionOrganizationConsumerApplicationSQL, true},
			{"recovery-share", recoverProviderDeletionOrganizationConsumerApplicationSQL, true},
		}
		for _, mode := range modes {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-application/"+mode.name+"/pending", mode.sql,
				args, mode.work, []any{"4", "1", fmt.Sprintf("%x", event), "pending", nil, nil, nil, nil, nil}, 1)
			other := scopes[1-i]
			otherCascade := sha256.Sum256(fmt.Appendf(nil, "session-scope-cascade-%d", other.number))
			for _, mismatch := range []struct {
				name  string
				index int
				value any
			}{
				{"tenant", 0, other.tenant}, {"organization", 1, other.organization}, {"provider", 2, "session-scope-absent"},
				{"cascade", 3, otherCascade[:16]}, {"generation", 4, "2"}, {"trigger", 5, "session-scope-absent"},
				{"contract-version", 6, int64(2)}, {"contract-fingerprint", 7, bytes.Repeat([]byte{0x78}, 32)},
			} {
				miss := slices.Clone(args)
				miss[mismatch.index] = mismatch.value
				measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-application/"+mode.name+"/"+mismatch.name,
					mode.sql, miss, mode.work, nil, 0)
			}
		}
		update := []any{cascade[:16], "1", int64(contract.Version), contract.Fingerprint[:], command[:16], at, batch[:16], int64(7), wire}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-application/work-update", updateProviderDeletionOrganizationConsumerApplicationSQL,
			update, true, nil, 1)
		for _, index := range []int{2, 3} {
			miss := slices.Clone(update)
			miss[index] = int64(2)
			if index == 3 {
				miss[index] = bytes.Repeat([]byte{0x78}, 32)
			}
			measureProviderDeletionSettlementStatement(t, ctx, tx, fmt.Sprintf("%s/organization-application/work-update/contract-%d-miss", scope.name, index),
				updateProviderDeletionOrganizationConsumerApplicationSQL, miss, true, nil, 0)
		}
		if err := tx.QueryRow(ctx, organizationSourceSnapshotSQL, args[:5]...).Scan(&ownerAfter); err != nil || !bytes.Equal(ownerBefore, ownerAfter) {
			t.Fatal("organization reads or rolled-back application changed provider, cascade or consumer", scope.name, err)
		}
		if tag, err := tx.Exec(ctx, updateProviderDeletionOrganizationConsumerApplicationSQL, update...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("prepare exact applied organization acknowledgement", scope.name, err)
		}
		for _, mode := range modes {
			measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-application/"+mode.name+"/applied", mode.sql,
				args, mode.work, []any{"4", "1", fmt.Sprintf("%x", event), "applied", command[:16], at, batch[:16], int64(7), wire}, 1)
		}
		measureProviderDeletionSettlementStatement(t, ctx, tx, scope.name+"/organization-application/work-update/already-applied", updateProviderDeletionOrganizationConsumerApplicationSQL,
			update, true, nil, 0)
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT organization_application_siblings; RELEASE SAVEPOINT organization_application_siblings"); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, organizationSourceSnapshotSQL, args[:5]...).Scan(&ownerAfter); err != nil || !bytes.Equal(ownerBefore, ownerAfter) {
			t.Fatal("rolled-back organization acknowledgement retained application state", scope.name, err)
		}
	}
	t.Log("New statements have no predecessor: incremental scope, settlement, link, source-manifest, acknowledgement, consumer application, cache-link, cache-checkpoint, cache-closure, audit-closure, organization-source and organization-application statement costs only; not full-command query count, issuer observation, admission, revocation, coordinator/commit latency, contention, cleanup completion or production latency")
}

func measureProviderDeletionSessionCacheLinkPage(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, want [][2][]byte) {
	t.Helper()
	description, err := tx.Conn().Prepare(ctx, "", sql)
	if err != nil {
		t.Fatal("describe native cache-link page", name, err)
	}
	var builder pgx.ExtendedQueryBuilder
	if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
		t.Fatal("encode actual native cache-link page bindings", name, err)
	}
	wantOIDs := []uint32{pgtype.ByteaOID, pgtype.NumericOID, pgtype.Int8OID}
	wantFormats := []int16{pgtype.BinaryFormatCode, pgtype.TextFormatCode, pgtype.BinaryFormatCode}
	after := sql == providerDeletionSessionCacheRevocationAfterPageSQL
	if after {
		wantOIDs = []uint32{pgtype.ByteaOID, pgtype.NumericOID, pgtype.ByteaOID, pgtype.Int8OID}
		wantFormats = []int16{pgtype.BinaryFormatCode, pgtype.TextFormatCode, pgtype.BinaryFormatCode, pgtype.BinaryFormatCode}
	}
	limit, nativeLimit := args[len(args)-1].(int32)
	if !nativeLimit || limit != 65 || !slices.Equal(description.ParamOIDs, wantOIDs) || !slices.Equal(builder.ParamFormats, wantFormats) {
		t.Fatal("cache-link native reader binding profile changed", name, fmt.Sprintf("%T", args[len(args)-1]), description.ParamOIDs, builder.ParamFormats)
	}
	query := func(statement string) pgx.Rows {
		return pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, statement,
			builder.ParamValues, description.ParamOIDs, builder.ParamFormats, nil))
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql), pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain native cache-link page", name, err)
		}
		var plans []struct{ Plan enforcementMutationQueryPlan }
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode cache-link page plan", name, err)
		}
		indexed := false
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			// A small range can use a bitmap probe and sort, but every node
			// including its pre-sort scan must stay within the native page cap.
			if p.Rows*p.Loops > float64(limit) || p.Filtered*p.Loops != 0 || p.RecheckFiltered*p.Loops != 0 || p.JoinFiltered*p.Loops != 0 ||
				p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
				t.Fatal("cache-link page exceeded native bounded-range work", name, p)
			}
			if p.Relation != "" && strings.Contains(p.Node, "Scan") {
				if p.Relation != "provider_deletion_session_revocation_links" ||
					p.Index == "" && p.Node != "Bitmap Heap Scan" {
					t.Fatal("cache-link page used unbounded link access", name, p)
				}
			}
			if p.Index != "" {
				if p.Index != "provider_deletion_session_revocation_links_pkey" || !strings.Contains(p.IndexCond, "cascade_id") ||
					!strings.Contains(p.IndexCond, "generation") || (after && !strings.Contains(p.IndexCond, "issuance_command_id >")) {
					t.Fatal("cache-link page lost its unique native prefix/range index", name, p)
				}
				indexed = true
			}
			for _, child := range p.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		if len(want) > 0 && !indexed {
			t.Fatal("populated cache-link page did not use its native unique index", name)
		}
		if sample == 0 {
			t.Logf("query=%s SQL=%s Go-bindings=(%T,%T,cursor-or-limit:%T) limit-type=%T OIDs=%v formats=%v first-plan=%s", name, sql,
				args[0], args[1], args[2], args[len(args)-1], description.ParamOIDs, builder.ParamFormats, wire)
		}
		started := time.Now()
		rows := query(sql)
		count := 0
		var previous []byte
		if after {
			previous = args[2].([]byte)
		}
		for rows.Next() {
			var issuance, revocation []byte
			if err := rows.Scan(&issuance, &revocation); err != nil || count >= len(want) || count >= int(limit) ||
				!bytes.Equal(issuance, want[count][0]) || !bytes.Equal(revocation, want[count][1]) || bytes.Compare(issuance, previous) <= 0 {
				rows.Close()
				t.Fatal("cache-link page changed its exact raw order or bounded result", name, count, err)
			}
			previous = issuance
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil || count != len(want) {
			t.Fatal("cache-link page returned the wrong bounded cardinality", name, count, len(want), err)
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s returned-rows=%d requested-with-lookahead=%d; five warm client executions after one warmup min=%s median=%s max=%s; normal planner, isolated warmed data, statement/lock timeout=1s; excludes EXPLAIN, fixture expectations, pool acquisition and full target lineage observation", name, len(want), limit, elapsed[0], elapsed[2], elapsed[4])
}

func measureProviderDeletionSettlementStatement(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, work bool, want []any, wantAffected int64) {
	t.Helper()
	cacheMutation := sql == createProviderDeletionSessionCacheProgressSQL || sql == updateProviderDeletionSessionCacheProgressSQL
	var cacheBefore storedProviderDeletionSessionCacheProgress
	var cacheBeforeErr error
	if cacheMutation {
		cacheBeforeErr = cacheBefore.scan(tx.QueryRow(ctx, selectProviderDeletionSessionCacheProgressSQL, args[:2]...))
		if cacheBeforeErr != nil && cacheBeforeErr != pgx.ErrNoRows {
			t.Fatal("read exact cache checkpoint predecessor", name, cacheBeforeErr)
		}
	}
	closureMutation := sql == updateProviderDeletionSessionCacheConsumerApplicationSQL || sql == updateProviderDeletionAuditApplicationSQL ||
		sql == updateProviderDeletionOrganizationConsumerApplicationSQL
	closureConsumer := "identity/session/valkey"
	if sql == updateProviderDeletionAuditApplicationSQL {
		closureConsumer = "audit"
	}
	if sql == updateProviderDeletionOrganizationConsumerApplicationSQL {
		closureConsumer = "organization"
	}
	closureArgs := []any{args[0], args[1], closureConsumer}
	const closureSnapshotSQL = `SELECT to_jsonb(u),jsonb_build_object(
 'siblings',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.consumer_id) FROM sso_providers.provider_deletion_consumers s
 WHERE (s.cascade_id,s.generation)=(u.cascade_id,u.generation) AND s.consumer_id<>u.consumer_id),
 'progress',(SELECT to_jsonb(p) FROM sso_providers.provider_deletion_session_cache_progress p
 WHERE (p.cascade_id,p.generation)=(u.cascade_id,u.generation)))
 FROM sso_providers.provider_deletion_consumers u
 WHERE u.cascade_id=$1 AND u.generation=$2::numeric AND u.consumer_id=$3`
	var closureBefore, closureOthers []byte
	if closureMutation {
		if err := tx.QueryRow(ctx, closureSnapshotSQL, closureArgs...).Scan(&closureBefore, &closureOthers); err != nil {
			t.Fatal("read exact closure consumer and sibling/checkpoint predecessors", name, err)
		}
	}
	codecs := tx.Conn().TypeMap()
	values, oids, formats, types := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args)), make([]string, len(args))
	if work {
		// Match kernel.encodeWorkParameters: generation remains binary text,
		// not a value described and encoded as numeric by pgx's direct reader.
		codecs = pgtype.NewMap()
		for i, arg := range args {
			formats[i] = pgtype.BinaryFormatCode
			switch arg.(type) {
			case string:
				oids[i] = pgtype.TextOID
			case []byte:
				oids[i] = pgtype.ByteaOID
			case int16:
				oids[i] = pgtype.Int2OID
			case int64:
				oids[i] = pgtype.Int8OID
			case bool:
				oids[i] = pgtype.BoolOID
			case time.Time:
				oids[i] = pgtype.TimestamptzOID
			default:
				t.Fatalf("unmeasured native settlement Work scalar %T", arg)
			}
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
			if err != nil {
				t.Fatal("encode exact native settlement Work binding", name, i, err)
			}
		}
	} else {
		description, err := tx.Conn().Prepare(ctx, "", sql)
		if err != nil {
			t.Fatal("describe exact settlement read", name, err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(codecs, description, args); err != nil {
			t.Fatal("encode exact settlement read", name, err)
		}
		values, oids, formats = builder.ParamValues, description.ParamOIDs, builder.ParamFormats
	}
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
		var wantOID uint32
		wantFormat := int16(pgtype.BinaryFormatCode)
		switch arg.(type) {
		case string:
			wantOID = pgtype.TextOID
			if !work {
				wantOID, wantFormat = pgtype.NumericOID, pgtype.TextFormatCode
				if sql == readProviderDeletionSessionSourceManifestSQL && i != 4 {
					wantOID = pgtype.TextOID
				}
				if sql == selectProviderDeletionSessionAcknowledgementOwnerSQL && i == 2 {
					wantOID = pgtype.TextOID
				}
				if sql == selectProviderDeletionSessionApplicationSQL && i != 4 {
					wantOID = pgtype.TextOID
				}
				if sql == selectProviderDeletionSessionCacheConsumerApplicationSQL && i != 4 {
					wantOID = pgtype.TextOID
				}
				if (sql == selectProviderDeletionAuditOriginalSQL || sql == selectProviderDeletionAuditApplicationSQL) && i != 4 {
					wantOID = pgtype.TextOID
				}
				if (sql == selectProviderDeletionOrganizationSourceSQL || sql == selectProviderDeletionOrganizationConsumerApplicationSQL) && i != 4 {
					wantOID = pgtype.TextOID
				}
				if sql == selectProviderDeletionSCIMSourceSQL && i != 4 {
					wantOID = pgtype.TextOID
				}
			}
		case []byte:
			wantOID = pgtype.ByteaOID
		case int16:
			wantOID = pgtype.Int2OID
		case int64:
			wantOID = pgtype.Int8OID
		case bool:
			wantOID = pgtype.BoolOID
		case time.Time:
			wantOID = pgtype.TimestamptzOID
		default:
			t.Fatalf("unmeasured native settlement scalar %T", arg)
		}
		if oids[i] != wantOID || formats[i] != wantFormat {
			t.Fatal("settlement native binding profile changed", name, i, types, oids, formats)
		}
		if raw, ok := arg.([]byte); cacheMutation && ok && raw == nil && values[i] != nil {
			t.Fatal("native nil byte cursor was not encoded as typed SQL NULL", name, i)
		}
	}
	query := func(statement string) pgx.Rows {
		return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, statement, values, oids, formats, nil))
	}
	wantRows := 0
	if len(want) != 0 {
		wantRows = 1
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		if _, err := tx.Exec(ctx, "SAVEPOINT session_settlement_sample"); err != nil {
			t.Fatal(err)
		}
		wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql), pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain exact settlement statement", name, err)
		}
		var plans []struct{ Plan enforcementMutationQueryPlan }
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode settlement plan", name, err)
		}
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			if p.Rows*p.Loops > 1 || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
				t.Fatal("settlement exceeded bounded exact-key work", name, p)
			}
			if p.Relation != "" && strings.Contains(p.Node, "Scan") && p.Index == "" && p.Node != "Bitmap Heap Scan" {
				t.Fatal("settlement lost indexed relation access", name, p)
			}
			for _, child := range p.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		if sample == 0 {
			t.Logf("query=%s SQL=%s Go-types=%v native-OIDs=%v formats=%v first-plan=%s", name, sql, types, oids, formats, wire)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_settlement_sample"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		rows := query(sql)
		count := 0
		for rows.Next() {
			actual, err := rows.Values()
			matches := slices.EqualFunc(actual, want, func(got, expected any) bool {
				if expectedTime, ok := expected.(time.Time); ok {
					gotTime, ok := got.(time.Time)
					return ok && gotTime.Equal(expectedTime)
				}
				return reflect.DeepEqual(got, expected)
			})
			if err != nil || !matches {
				rows.Close()
				t.Fatal("settlement returned the wrong exact result", name, actual, want, err)
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil || count != wantRows || rows.CommandTag().RowsAffected() != wantAffected {
			t.Fatal("wrong settlement row cardinality", name, count, wantRows, rows.CommandTag(), err)
		}
		if closureMutation {
			var current, others []byte
			if err := tx.QueryRow(ctx, closureSnapshotSQL, closureArgs...).Scan(&current, &others); err != nil ||
				!bytes.Equal(others, closureOthers) || wantAffected == 0 && !bytes.Equal(current, closureBefore) {
				t.Fatal("consumer closure mutation changed an unrelated owner or denied proof", name, err)
			}
			if wantAffected == 1 {
				var exact bool
				var err error
				if sql == updateProviderDeletionOrganizationConsumerApplicationSQL {
					err = tx.QueryRow(ctx, `SELECT state='applied' AND contract_version=$3 AND contract_fingerprint=$4
 AND applied_command_id=$5 AND applied_at=$6 AND organization_ack_batch_command_id=$7
 AND organization_ack_key_version=$8 AND organization_acknowledgement=$9
 AND session_ack_command_id IS NULL AND session_ack_digest IS NULL AND cache_ack_key_version IS NULL AND cache_acknowledgement IS NULL
 AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='organization'`, args...).Scan(&exact)
				} else if sql == updateProviderDeletionAuditApplicationSQL {
					err = tx.QueryRow(ctx, `SELECT state='applied' AND contract_version=$3 AND contract_fingerprint=$4
 AND applied_command_id=$5 AND audit_ack_command_id=$6 AND audit_ack_digest=$7 AND applied_at=$8
 AND session_ack_command_id IS NULL AND session_ack_digest IS NULL AND cache_ack_key_version IS NULL AND cache_acknowledgement IS NULL
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='audit'`, args...).Scan(&exact)
				} else {
					err = tx.QueryRow(ctx, `SELECT state='applied' AND contract_version=$3 AND contract_fingerprint=$4
 AND applied_command_id=$5 AND applied_at=$6 AND cache_ack_key_version=$7 AND cache_acknowledgement=$8
 AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session/valkey'`, args...).Scan(&exact)
				}
				if err != nil || !exact {
					t.Fatal("native closure update did not retain exact consumer application proof", name, err)
				}
			}
		}
		if cacheMutation {
			expected, expectedErr := cacheBefore, cacheBeforeErr
			if wantAffected == 1 {
				expectedErr = nil
				if sql == createProviderDeletionSessionCacheProgressSQL {
					expected = storedProviderDeletionSessionCacheProgress{projection: args[2].([]byte), ack: args[3].([]byte), revision: 1,
						cursor: args[4].([]byte), count: args[5].(int64), exhausted: args[6].(bool), command: args[7].([]byte)}
				} else {
					expected.revision, expected.cursor, expected.count = args[4].(int64), args[5].([]byte), args[6].(int64)
					expected.exhausted, expected.command = args[7].(bool), args[8].([]byte)
				}
			}
			var actual storedProviderDeletionSessionCacheProgress
			err := actual.scan(tx.QueryRow(ctx, selectProviderDeletionSessionCacheProgressSQL, args[:2]...))
			if err != expectedErr || err == nil && !reflect.DeepEqual(actual, expected) {
				t.Fatal("cache checkpoint mutation returned the wrong exact stored proof", name, actual, expected, err)
			}
		}
		if sql == linkProviderDeletionSessionRevocationSQL {
			var linked []byte
			if err := tx.QueryRow(ctx, readProviderDeletionSessionRevocationLinkSQL, args[:3]...).Scan(&linked); err != nil || !bytes.Equal(linked, args[3].([]byte)) {
				t.Fatal("native Work insert did not retain the exact revocation link", name, err)
			}
		}
		if sql == insertProviderDeletionSessionSourceManifestSQL {
			var version, streams int16
			var protocol string
			err := tx.QueryRow(ctx, `SELECT profile_version,protocol,required_streams
 FROM sso_providers.provider_deletion_session_source_manifests
 WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session'`, args[0]).Scan(&version, &protocol, &streams)
			if err != nil || version != 1 || protocol != args[1].(string) || streams != args[2].(int16) {
				t.Fatal("native Work insert did not retain the exact source manifest", name, err)
			}
		}
		if sql == updateProviderDeletionSessionApplicationSQL {
			var state string
			var command, ack, digest []byte
			var at time.Time
			err := tx.QueryRow(ctx, `SELECT state,applied_command_id,session_ack_command_id,session_ack_digest,applied_at
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session'`, args[:2]...).Scan(&state, &command, &ack, &digest, &at)
			if err != nil || state != "applied" || !bytes.Equal(command, args[4].([]byte)) || !bytes.Equal(ack, args[5].([]byte)) ||
				!bytes.Equal(digest, args[6].([]byte)) || !at.Equal(args[7].(time.Time)) {
				t.Fatal("native Work update did not retain the exact owner application proof", name, err)
			}
			var siblings int
			var pending bool
			err = tx.QueryRow(ctx, `SELECT count(*),bool_and(state='pending' AND applied_command_id IS NULL
 AND session_ack_command_id IS NULL AND session_ack_digest IS NULL AND applied_at IS NULL)
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id<>'identity/session'`, args[:2]...).Scan(&siblings, &pending)
			if err != nil || siblings != 8 || !pending {
				t.Fatal("session application changed a pending sibling consumer", name, siblings, pending, err)
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_settlement_sample; RELEASE SAVEPOINT session_settlement_sample"); err != nil {
			t.Fatal(err)
		}
		if closureMutation {
			var current, others []byte
			if err := tx.QueryRow(ctx, closureSnapshotSQL, closureArgs...).Scan(&current, &others); err != nil ||
				!bytes.Equal(current, closureBefore) || !bytes.Equal(others, closureOthers) {
				t.Fatal("rolled-back consumer closure mutation changed a consumer or checkpoint", name, err)
			}
		}
		if cacheMutation {
			var actual storedProviderDeletionSessionCacheProgress
			err := actual.scan(tx.QueryRow(ctx, selectProviderDeletionSessionCacheProgressSQL, args[:2]...))
			if err != cacheBeforeErr || err == nil && !reflect.DeepEqual(actual, cacheBefore) {
				t.Fatal("rolled-back cache checkpoint mutation changed its predecessor", name, actual, cacheBefore, err)
			}
		}
		if sql == linkProviderDeletionSessionRevocationSQL {
			var linked []byte
			if err := tx.QueryRow(ctx, readProviderDeletionSessionRevocationLinkSQL, args[:3]...).Scan(&linked); err != pgx.ErrNoRows {
				t.Fatal("rolled-back native Work insert retained a revocation link", name, err)
			}
		}
		if sql == insertProviderDeletionSessionSourceManifestSQL {
			var present bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_source_manifests
 WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session')`, args[0]).Scan(&present); err != nil || present {
				t.Fatal("rolled-back native Work insert retained a source manifest", name, err)
			}
		}
		if sql == updateProviderDeletionSessionApplicationSQL {
			var pending bool
			if err := tx.QueryRow(ctx, `SELECT state='pending' AND applied_command_id IS NULL AND session_ack_command_id IS NULL
 AND session_ack_digest IS NULL AND applied_at IS NULL FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session'`, args[:2]...).Scan(&pending); err != nil || !pending {
				t.Fatal("rolled-back native Work update retained an application proof", name, err)
			}
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s returned-rows=%d affected-rows=%d; five warm client executions after one warmup min=%s median=%s max=%s; statement/lock timeout=1s; excludes EXPLAIN, setup, rollback, pool acquisition, coordinator and commit", name, wantRows, wantAffected, elapsed[0], elapsed[2], elapsed[4])
}

func measureProviderDeletionInventoryScope(t *testing.T, ctx context.Context, tx pgx.Tx, name string, args []any, found, ready bool) {
	t.Helper()
	query := providerDeletionSessionInventoryScopeSQL
	t.Logf("inventory-scope=%s typed-bindings=[%T %T %T %T %T %T %T %T %T] SQL=%s", name,
		args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8], query)
	for sample := 0; sample < 4; sample++ {
		var protocol string
		var indexReady bool
		started := time.Now()
		err := tx.QueryRow(ctx, query, args...).Scan(&protocol, &indexReady)
		elapsed := time.Since(started)
		if (found && (err != nil || protocol != providerProtocolSAML || ready != indexReady)) || (!found && err != pgx.ErrNoRows) {
			t.Fatal("inventory scope returned the wrong status/index readiness", name, err)
		}
		var raw []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&raw); err != nil {
			t.Fatal("explain exact inventory scope with native bindings", name, err)
		}
		var plans []struct{ Plan enforcementMutationQueryPlan }
		if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.SharedHit+plans[0].Plan.SharedRead > 80 {
			t.Fatalf("inventory scope exceeded bounded catalog/provider work (%s): %v %s", name, err, raw)
		}
		if sample > 0 {
			t.Logf("inventory-scope=%s warm_sample=%d client=%s (not full operation) exact_plan=%s", name, sample, elapsed, raw)
		}
	}
}

func measureProviderDeletionSessionScope(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, work bool, want int) {
	t.Helper()
	codecs := tx.Conn().TypeMap()
	values, oids, formats, types := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args)), make([]string, len(args))
	if work {
		// Match kernel.encodeWorkParameters, including the contract's int64.
		codecs = pgtype.NewMap()
		for i, arg := range args {
			formats[i] = pgtype.BinaryFormatCode
			switch arg.(type) {
			case string:
				oids[i] = pgtype.TextOID
			case []byte:
				oids[i] = pgtype.ByteaOID
			case int64:
				oids[i] = pgtype.Int8OID
			default:
				t.Fatalf("unmeasured native session scope Work scalar %T", arg)
			}
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
			if err != nil {
				t.Fatal("encode exact native session scope Work binding", name, i, err)
			}
		}
	} else {
		description, err := tx.Conn().Prepare(ctx, "", sql)
		if err != nil {
			t.Fatal("describe exact session scope preflight", name, err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(codecs, description, args); err != nil {
			t.Fatal("encode exact session scope preflight", name, err)
		}
		values, oids, formats = builder.ParamValues, description.ParamOIDs, builder.ParamFormats
	}
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
		wantOID, wantFormat := uint32(pgtype.TextOID), int16(pgtype.BinaryFormatCode)
		if !work {
			wantFormat = pgtype.TextFormatCode
			if i == 4 || i == 10 {
				wantOID = pgtype.NumericOID
			}
		}
		switch arg.(type) {
		case []byte:
			wantOID, wantFormat = pgtype.ByteaOID, pgtype.BinaryFormatCode
		case int64:
			wantOID, wantFormat = pgtype.Int8OID, pgtype.BinaryFormatCode
		}
		if oids[i] != wantOID || formats[i] != wantFormat {
			t.Fatal("session scope native binding profile changed", name, i, types, oids, formats)
		}
	}
	query := func(statement string) pgx.Rows {
		return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, statement, values, oids, formats, nil))
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		if _, err := tx.Exec(ctx, "SAVEPOINT session_scope_sample"); err != nil {
			t.Fatal(err)
		}
		wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql), pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain exact session scope statement", name, err)
		}
		var plans []struct {
			Plan      enforcementMutationQueryPlan `json:"Plan"`
			Planning  float64                      `json:"Planning Time"`
			Execution float64                      `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode session scope plan", name, err)
		}
		clear(wire)
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			if p.Rows*p.Loops > 1 || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
				t.Fatal("session scope exceeded bounded key lookup work", name, p)
			}
			if p.Relation != "" && strings.Contains(p.Node, "Scan") && p.Index == "" && p.Node != "Bitmap Heap Scan" {
				t.Fatal("session scope lost indexed relation access", name, p)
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
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_scope_sample"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		rows := query(sql)
		count := 0
		for rows.Next() {
			var present bool
			if err := rows.Scan(&present); err != nil || !present {
				rows.Close()
				t.Fatal("session scope returned an invalid authorization result", name, err)
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil || count != want {
			t.Fatal("wrong session scope cardinality", name, count, want, err)
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT session_scope_sample; RELEASE SAVEPOINT session_scope_sample"); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s rows=%d; five warm client executions after one warmup min=%s median=%s max=%s; statement/lock timeout=1s; excludes EXPLAIN, setup, rollback, pool acquisition, coordinator and commit", name, want, elapsed[0], elapsed[2], elapsed[4])
}
