//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Synthetic statement-cost evidence does not establish provider authority,
// organization-projector cost, coordinator/commit latency or cleanup completion.
// The real provider tombstone trigger is installed; no organization trigger is
// fabricated to make the standalone provider CAS resemble the complete command.
func TestNativeProviderDeletionQueryScale(t *testing.T) {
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
			t.Error("rollback provider deletion query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321},
		ProviderEnableMigrationSource{Version: 323},
		LoginTransactionMigrationSource{Version: 324},
		ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		LoginTransactionProtocolMigrationSource{Version: 332, ValidationVersion: 333},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		LoginTransactionSAMLProtocolMigrationSource{Version: 336, ValidationVersion: 337},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411},
		ProviderDeletionAdmissionMigrationSource{Version: 412},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load production provider deletion query schema", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install production provider deletion query schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "deletion-cost-hot", "deletion-cost-provider"
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,deletion_cascade_id,protocol)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'deletion-cost-cold-'||(1+(n-16001)%100)::text END,
 'deletion-cost-org-'||scope::text,$2,sha256(convert_to('deletion-cost-issuer-'||n::text,'UTF8')),
 decode('01','hex'),1,1,3,decode('01','hex'),1,
 CASE WHEN scope%2=0 THEN substring(sha256(convert_to('deletion-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16) END,
 CASE n WHEN 15998 THEN 'oauth2' WHEN 15996 THEN 'saml' ELSE 'oidc' END
 FROM (SELECT n,CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END scope FROM generate_series(1,20000) n) population`, tenant, provider); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed dense and sparse provider predecessors and tombstones", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version)
 SELECT $1,'deletion-cost-org-15999','deletion-cost-neighbor-'||n::text,
 sha256(convert_to('deletion-cost-neighbor-'||n::text,'UTF8')),decode('01','hex'),1,1,3,decode('01','hex'),1
 FROM generate_series(1,64) n`, tenant); err != nil || tag.RowsAffected() != 64 {
		t.Fatal("seed dense organization provider competitors", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'deletion-cost-command-'||n::text,p.tenant_id,p.organization_id,p.provider_id,
 decode('01','hex'),sha256(convert_to('deletion-cost-command-'||n::text,'UTF8')),1
 FROM generate_series(1,20000) n JOIN sso_providers.providers p ON p.tenant_id=
 CASE WHEN n<=16000 THEN $1::text ELSE 'deletion-cost-cold-'||(1+(n-16001)%100)::text END
 AND p.organization_id='deletion-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text
 AND p.provider_id=$2`, tenant, provider); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed retained deletion command effects", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
 trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT substring(sha256(convert_to('deletion-cost-cascade-'||n::text,'UTF8')) FROM 1 FOR 16),1,
 'deletion-cost-command-'||n::text,'identity-lifecycle-consumers-v1',3,2,
 encode(sha256(convert_to('deletion-cost-event-'||n::text,'UTF8')),'hex'),1,
 statement_timestamp(),statement_timestamp()+interval '1 day',false,1,'pending'
 FROM generate_series(1,20000) n`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed retained pending deletion receipts", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.command_effects
 (command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 SELECT 'deletion-cost-insert-'||command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation
 FROM sso_providers.command_effects WHERE command_id IN ('deletion-cost-command-15999','deletion-cost-command-19801')`); err != nil || tag.RowsAffected() != 2 {
		t.Fatal("seed the exact scoped owners for new pending receipts", err)
	}
	contracts := make([]deletionContract, 0, len(providerDeletionConsumers))
	for _, consumer := range providerDeletionConsumers {
		digest := sha256.Sum256([]byte("deletion-cost-contract-" + consumer))
		contracts = append(contracts, deletionContract{ID: consumer, Version: 1, Fingerprint: hex.EncodeToString(digest[:])})
	}
	manifest, err := json.Marshal(contracts)
	if err != nil || len(contracts) != 9 {
		t.Fatal("encode fixed nine-consumer manifest", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT c.cascade_id,1,p.id,p.version,decode(p.fingerprint,'hex'),'pending'
 FROM sso_providers.provider_deletion_cascades c
 CROSS JOIN jsonb_to_recordset($1::jsonb) AS p(id text,version bigint,fingerprint text)
 WHERE c.command_id NOT IN ('deletion-cost-command-15999','deletion-cost-command-19801')`, string(manifest)); err != nil || tag.RowsAffected() != 179982 {
		t.Fatal("seed retained consumer population except measured batch targets", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.login_transactions
 (tenant_id,organization_id,provider_id,provider_version,credential_generation,mapping_version,
 start_command_id,callback_command_id,protocol,state_key_version,state_digest,pkce_key_version,pkce_commitment,
 binding_envelope,verifier_envelope,issued_at,expires_at,completed_at)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'deletion-cost-cold-'||(1+(n-16001)%100)::text END,
 CASE WHEN n<=16000 THEN 'deletion-cost-org-16000' ELSE 'deletion-cost-org-40' END,$2,2,1,1,
 'deletion-cost-login-start-'||n::text,'deletion-cost-login-callback-'||n::text,'oidc',1,
 sha256(convert_to('deletion-cost-login-state-'||n::text,'UTF8')),1,
 sha256(convert_to('deletion-cost-login-pkce-'||n::text,'UTF8')),
 decode(repeat(encode(sha256(convert_to('deletion-cost-login-binding-'||n::text,'UTF8')),'hex'),CASE WHEN terminal THEN 8 ELSE 32 END),'hex'),
 CASE WHEN NOT terminal THEN decode(repeat('02',256),'hex') END,
 statement_timestamp()-interval '1 minute',statement_timestamp()+interval '9 minutes',
 CASE WHEN terminal THEN statement_timestamp()-interval '30 seconds' END
 FROM (SELECT n,CASE WHEN n<=16000 THEN n%4=0 ELSE ((n-16001)/100)%4=0 END terminal
 FROM generate_series(1,20000) n) population`, tenant, provider); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed skewed active and terminal OIDC login history", err)
	}
	const denseProtocolLogins = 4001
	const protocolPartitionLogins = denseProtocolLogins*2 + 1
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.login_transactions
 (tenant_id,organization_id,provider_id,provider_version,credential_generation,mapping_version,
 start_command_id,callback_command_id,protocol,state_key_version,state_digest,pkce_key_version,pkce_commitment,
 binding_envelope,verifier_envelope,issued_at,expires_at)
 SELECT $1,'deletion-cost-org-'||organization::text,$2,2,1,1,
 'deletion-cost-login-start-'||n::text,'deletion-cost-login-callback-'||n::text,protocol,1,
 sha256(convert_to('deletion-cost-login-state-'||n::text,'UTF8')),
 CASE WHEN protocol<>'saml' THEN 1 END,
 CASE WHEN protocol<>'saml' THEN sha256(convert_to('deletion-cost-login-pkce-'||n::text,'UTF8')) END,
 decode(repeat(encode(sha256(convert_to('deletion-cost-login-binding-'||n::text,'UTF8')),'hex'),32),'hex'),
 CASE WHEN protocol<>'saml' THEN decode(repeat('02',256),'hex') END,
 statement_timestamp()-interval '1 minute',
 statement_timestamp()+CASE WHEN protocol='saml' THEN interval '4 minutes' ELSE interval '9 minutes' END
 FROM (
   SELECT * FROM (VALUES (20001,15998,'oauth2'),(20002,15996,'saml'),(20003,15994,'oauth2')) selected(n,organization,protocol)
   UNION ALL SELECT n,15998,'oauth2' FROM generate_series(20004,24003) n
   UNION ALL SELECT n,15996,'saml' FROM generate_series(24004,28003) n
 ) population`, tenant, provider); err != nil || tag.RowsAffected() != protocolPartitionLogins {
		t.Fatal("seed OAuth2, no-PKCE SAML and provider/login protocol mismatch custody", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.command_effects;
 ANALYZE sso_providers.provider_deletion_cascades; ANALYZE sso_providers.provider_deletion_consumers;
 ANALYZE sso_providers.login_transactions;
 SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense, sparse, consumers, logins, activeLogins, denseLogins, sparseLogins, denseOAuth2, denseSAML int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id=$1),
 count(*) FILTER(WHERE tenant_id='deletion-cost-cold-1'),(SELECT count(*) FROM sso_providers.provider_deletion_consumers),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','provider_deletion_consumers','login_transactions') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','command_effects','provider_deletion_cascades','provider_deletion_consumers','login_transactions')),
 (SELECT count(*) FROM sso_providers.login_transactions),
 (SELECT count(*) FROM sso_providers.login_transactions WHERE completed_at IS NULL),
 (SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id=$1),
	(SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id='deletion-cost-cold-1'),
	(SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id=$1 AND organization_id='deletion-cost-org-15998' AND protocol='oauth2' AND completed_at IS NULL),
	(SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id=$1 AND organization_id='deletion-cost-org-15996' AND protocol='saml' AND completed_at IS NULL)
 FROM sso_providers.providers`, tenant).Scan(&engine, &total, &dense, &sparse, &consumers, &columns, &indexes, &logins, &activeLogins, &denseLogins, &sparseLogins, &denseOAuth2, &denseSAML); err != nil || total != 20064 || dense != 16064 || sparse != 40 || consumers != 179982 || logins != 20000+protocolPartitionLogins || activeLogins != 15000+protocolPartitionLogins || denseLogins != 16000+protocolPartitionLogins || sparseLogins != 40 || denseOAuth2 != denseProtocolLogins || denseSAML != denseProtocolLogins {
		t.Fatal("inspect provider deletion statement distribution", total, dense, sparse, consumers, logins, activeLogins, denseLogins, sparseLogins, err)
	}
	t.Logf("PostgreSQL=%s providers=20064 effects=20002 cascades=20000, dense tenant=%d with 65 providers at its CAS target organization, 100 sparse tenants=%d each, consumers=%d; actual-column-types=%s actual-indexes=%s; normal planner, refreshed statistics, isolated connection, no competing load; synthetic statement costs, not production latency", engine, dense, sparse, consumers, columns, indexes)
	t.Logf("login history=%d active=%d terminal=%d; 20000 OIDC rows, active dense OAuth2=%d and SAML=%d, one protocol mismatch; dense tenant=%d, 100 sparse tenant/providers=%d each; active binding=1024 bytes and PKCE verifier=256 bytes except no-PKCE SAML, terminal binding=256 bytes and verifier absent", logins, activeLogins, logins-activeLogins, denseOAuth2, denseSAML, denseLogins, sparseLogins)
	for _, scope := range []struct {
		name, tenant, predecessor, receipt string
		batch                              int
	}{
		{"dense", tenant, "deletion-cost-org-15999", "deletion-cost-org-16000", 15999},
		{"sparse", "deletion-cost-cold-1", "deletion-cost-org-39", "deletion-cost-org-40", 19801},
	} {
		keys := []any{scope.tenant, scope.predecessor, provider}
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/predecessor", prepareProviderDeletionSQL, keys, 1)
		// Measure the read before the rollback-only CAS samples leave dead index
		// entries on the ordinary-disabled control row.
		settlement := []any{scope.tenant, scope.receipt, provider, "2"}
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/directory-deleted-provider-lock", directoryLockDeletedProviderForSettlementSQL, settlement, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value string
		}{
			{"ordinary-disabled", 1, scope.predecessor},
			{"tenant", 0, "deletion-cost-absent"},
			{"organization", 1, "deletion-cost-absent"},
			{"provider", 2, "deletion-cost-absent"},
			{"same-aggregate", 3, "3"},
			{"older-aggregate", 3, "4"},
		} {
			args := slices.Clone(settlement)
			args[mismatch.index] = mismatch.value
			measureProviderDeletionStatement(t, ctx, tx, scope.name+"/directory-deleted-provider-lock-"+mismatch.name, directoryLockDeletedProviderForSettlementSQL, args, 0)
		}
		cascade := sha256.Sum256([]byte("deletion-cost-new-cascade"))
		cas := append(slices.Clone(keys), "4", []byte{2}, "1", cascade[:16], "3", "oidc", []byte{1})
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/cas", applyProviderDeletionSQL, cas, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"version", 7, "2"}, {"protocol", 8, "oauth2"}, {"configuration", 9, []byte{9}},
			{"organization", 1, "deletion-cost-absent"}, {"provider", 2, "deletion-cost-absent"},
		} {
			args := slices.Clone(cas)
			args[mismatch.index] = mismatch.value
			measureProviderDeletionStatement(t, ctx, tx, scope.name+"/cas-"+mismatch.name, applyProviderDeletionSQL, args, 0)
		}
		marked := slices.Clone(cas)
		marked[1] = scope.receipt
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/cas-tombstone", applyProviderDeletionSQL, marked, 0)
		receiptNumber := 16000
		if scope.name == "sparse" {
			receiptNumber = 19901
		}
		receipt := []any{fmt.Sprintf("deletion-cost-command-%d", receiptNumber), scope.tenant, scope.receipt, provider, "3"}
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/receipt", readProviderDeletionReceiptSQL, receipt, 1)
		for _, index := range []int{0, 1, 2, 3, 4} {
			args := slices.Clone(receipt)
			args[index] = "deletion-cost-absent"
			if index == 4 {
				args[index] = "4"
			}
			want := 0
			if index == 4 {
				want = 1 // LEFT JOIN retains the effect with a NULL receipt.
			}
			measureProviderDeletionStatement(t, ctx, tx, fmt.Sprintf("%s/receipt-mismatch-%d", scope.name, index), readProviderDeletionReceiptSQL, args, want)
		}
		digest := sha256.Sum256(fmt.Appendf(nil, "deletion-cost-cascade-%d", scope.batch))
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/nine-consumers", insertProviderDeletionConsumersSQL, []any{digest[:16], string(manifest)}, 9)
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/empty-consumers", insertProviderDeletionConsumersSQL, []any{digest[:16], "[]"}, 0)
		admitted := time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC)
		deletionID := sha256.Sum256([]byte("deletion-cost-new-receipt-" + scope.name))
		eventID := sha256.Sum256([]byte("deletion-cost-new-event-" + scope.name))
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/pending-receipt-insert", insertProviderDeletionCascadeSQL, []any{
			deletionID[:16], fmt.Sprintf("deletion-cost-insert-deletion-cost-command-%d", scope.batch), "4", "2",
			hex.EncodeToString(eventID[:]), admitted, admitted.Add(time.Hour), scope.name == "dense", "1",
		}, 1)
	}
	for _, keys := range [][]any{{tenant, "deletion-cost-absent", provider}, {"deletion-cost-cold-1", "deletion-cost-org-16000", provider}, {"deletion-cost-absent", "deletion-cost-org-16000", provider}} {
		measureProviderDeletionStatement(t, ctx, tx, "absent/predecessor", prepareProviderDeletionSQL, keys, 0)
	}
	for _, scope := range []struct {
		name, protocol            string
		organization, login, want int
	}{
		{"oauth2", "oauth2", 15998, 20001, 1},
		{"saml-no-pkce", "saml", 15996, 20002, 1},
		{"provider-login-protocol-mismatch", "oauth2", 15994, 20003, 0},
	} {
		cascade := sha256.Sum256(fmt.Appendf(nil, "deletion-cost-cascade-%d", scope.organization))
		prepare := []any{tenant, fmt.Sprintf("deletion-cost-org-%d", scope.organization), provider, cascade[:16], fmt.Sprintf("deletion-cost-login-start-%d", scope.login)}
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-prepare", prepareUnstartedProviderLoginSQL, prepare, scope.want)
		binding := sha256.Sum256(fmt.Appendf(nil, "deletion-cost-login-binding-%d", scope.login))
		original := sha256.Sum256(bytes.Repeat(binding[:], 32))
		retire := append(slices.Clone(prepare), fmt.Sprintf("deletion-cost-login-callback-%d", scope.login), original[:], bytes.Repeat([]byte{3}, 256), scope.protocol)
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-write", retireUnstartedProviderLoginSQL, retire, scope.want)
		if scope.want == 1 {
			wrongProtocol := slices.Clone(retire)
			wrongProtocol[8] = "oidc"
			measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-write-protocol", retireUnstartedProviderLoginSQL, wrongProtocol, 0)
		}
	}
	for _, scope := range []struct {
		name, tenant, organization string
		cascade, active, terminal  int
	}{
		{"dense", tenant, "deletion-cost-org-16000", 16000, 15999, 16000},
		{"sparse", "deletion-cost-cold-1", "deletion-cost-org-40", 19901, 19901, 19601},
	} {
		cascade := sha256.Sum256(fmt.Appendf(nil, "deletion-cost-cascade-%d", scope.cascade))
		prepare := []any{scope.tenant, scope.organization, provider, cascade[:16], fmt.Sprintf("deletion-cost-login-start-%d", scope.active)}
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-prepare", prepareUnstartedProviderLoginSQL, prepare, 1)
		binding := sha256.Sum256(fmt.Appendf(nil, "deletion-cost-login-binding-%d", scope.active))
		original := sha256.Sum256(bytes.Repeat(binding[:], 32))
		retire := append(slices.Clone(prepare), fmt.Sprintf("deletion-cost-login-callback-%d", scope.active), original[:], bytes.Repeat([]byte{3}, 256), "oidc")
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-write", retireUnstartedProviderLoginSQL, retire, 1)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"cascade", 3, bytes.Repeat([]byte{9}, 16)},
			{"organization", 1, "deletion-cost-org-absent"},
			{"start", 4, "deletion-cost-login-start-absent"},
		} {
			for _, query := range []struct {
				name, sql string
				args      []any
			}{
				{"prepare", prepareUnstartedProviderLoginSQL, prepare},
				{"write", retireUnstartedProviderLoginSQL, retire},
			} {
				args := slices.Clone(query.args)
				args[mismatch.index] = mismatch.value
				measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-"+query.name+"-"+mismatch.name, query.sql, args, 0)
			}
		}
		wrongDigest := slices.Clone(retire)
		wrongDigest[6] = bytes.Repeat([]byte{9}, 32)
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-write-digest", retireUnstartedProviderLoginSQL, wrongDigest, 0)
		wrongProtocol := slices.Clone(retire)
		wrongProtocol[8] = "oauth2"
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-write-protocol", retireUnstartedProviderLoginSQL, wrongProtocol, 0)
		terminalPrepare := slices.Clone(prepare)
		terminalPrepare[4] = fmt.Sprintf("deletion-cost-login-start-%d", scope.terminal)
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-prepare-terminal", prepareUnstartedProviderLoginSQL, terminalPrepare, 1)
		terminalBinding := sha256.Sum256(fmt.Appendf(nil, "deletion-cost-login-binding-%d", scope.terminal))
		terminalDigest := sha256.Sum256(bytes.Repeat(terminalBinding[:], 8))
		terminalRetire := slices.Clone(retire)
		terminalRetire[4], terminalRetire[5], terminalRetire[6] = terminalPrepare[4], fmt.Sprintf("deletion-cost-login-callback-%d", scope.terminal), terminalDigest[:]
		measureProviderDeletionStatement(t, ctx, tx, scope.name+"/login-retirement-write-terminal", retireUnstartedProviderLoginSQL, terminalRetire, 0)
	}
	t.Log("Not measured here: unchanged command-effect/audit/outbox statements, actor/organization locks, real organization deletion projector/role trigger, full command query count, commit, contention and external cleanup; this fixture does not replace native journey proof")
}

func measureProviderDeletionStatement(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, want int) {
	t.Helper()
	query := func(statement string) (pgx.Rows, []uint32, []int16) {
		return samlLogoutRelayQueryRows(t, ctx, tx, statement, args)
	}
	rawBindings := sql == directoryLockDeletedProviderForSettlementSQL || sql == prepareUnstartedProviderLoginSQL
	if rawBindings {
		// These reads use raw pgx, not Work's fixed binary codec profile.
		// Infer parameter OIDs and preserve pgx's per-value format selection.
		description, err := tx.Conn().Prepare(ctx, "", sql)
		if err != nil {
			t.Fatal("describe native provider deletion read", name, err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
			t.Fatal("encode native provider deletion read", name, err)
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
	var elapsed []time.Duration
	for sample := range 6 {
		if _, err := tx.Exec(ctx, "SAVEPOINT deletion_query_sample"); err != nil {
			t.Fatal(err)
		}
		rows, oids, formats := query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + sql)
		for i, value := range args {
			wantOID := uint32(pgtype.TextOID)
			wantFormat := int16(pgtype.BinaryFormatCode)
			if rawBindings {
				wantFormat = pgtype.TextFormatCode
				if sql == directoryLockDeletedProviderForSettlementSQL && i == 3 {
					wantOID = pgtype.NumericOID
				}
			}
			switch value.(type) {
			case []byte:
				wantOID = pgtype.ByteaOID
				wantFormat = pgtype.BinaryFormatCode
			case time.Time:
				wantOID = pgtype.TimestamptzOID
			case bool:
				wantOID = pgtype.BoolOID
			}
			if oids[i] != wantOID || formats[i] != wantFormat {
				rows.Close()
				t.Fatal("provider deletion changed native binding profile", name, i, oids, formats)
			}
		}
		wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain production provider deletion statement", name, err)
		}
		var plans []struct {
			Plan      enforcementMutationQueryPlan `json:"Plan"`
			Planning  float64                      `json:"Planning Time"`
			Execution float64                      `json:"Execution Time"`
			Triggers  json.RawMessage              `json:"Triggers,omitempty"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode provider deletion plan", name, err)
		}
		clear(wire)
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			rowBound := float64(1)
			if sql == insertProviderDeletionConsumersSQL {
				rowBound = 9
			}
			// The heap must still produce at most one logical row. The bitmap
			// can see up to two tuple versions per rollback-only write sample.
			if sql == applyProviderDeletionSQL && p.Node == "Bitmap Index Scan" && p.Index == "providers_pkey" {
				rowBound = 16
			}
			if p.Rows*p.Loops > rowBound || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 {
				t.Fatal("provider deletion exceeded bounded statement work", name, p)
			}
			if strings.Contains(p.Node, "Scan") && p.Relation != "" && p.Index == "" && p.Node != "Bitmap Heap Scan" {
				t.Fatal("provider deletion lost indexed relation access", name, p)
			}
			if strings.Contains(p.Node, "Scan") && p.Relation == "providers" && args[1] == "deletion-cost-org-15999" && (sql == prepareProviderDeletionSQL || sql == applyProviderDeletionSQL) {
				access := p
				if p.Node == "Bitmap Heap Scan" && len(p.Plans) == 1 {
					access = p.Plans[0]
				}
				if access.Index != "providers_pkey" || !strings.Contains(access.IndexCond, "tenant_id") || !strings.Contains(access.IndexCond, "organization_id") || !strings.Contains(access.IndexCond, "provider_id") {
					t.Fatal("dense provider deletion lost its full primary-key lookup", name, p)
				}
			}
			if strings.Contains(p.Node, "Scan") && p.Relation == "login_transactions" && (sql == prepareUnstartedProviderLoginSQL || sql == retireUnstartedProviderLoginSQL) {
				access := p
				if p.Node == "Bitmap Heap Scan" && len(p.Plans) == 1 {
					access = p.Plans[0]
				}
				byStart := access.Index == "login_transactions_start_command_id_key" && strings.Contains(access.IndexCond, "start_command_id")
				byCallback := sql == retireUnstartedProviderLoginSQL && access.Index == "login_transactions_callback_command_id_key" &&
					strings.Contains(access.IndexCond, "callback_command_id")
				// A sparse scope may use the full provider index prefix, but
				// it must examine no more rows than a unique-command lookup.
				boundedScope := sql == retireUnstartedProviderLoginSQL && p.Rows+p.Filtered <= 1 && access.Rows <= 1 &&
					access.Index == "login_transactions_active_provider_version_idx" &&
					strings.Contains(access.IndexCond, "tenant_id") && strings.Contains(access.IndexCond, "organization_id") &&
					strings.Contains(access.IndexCond, "provider_id")
				if !byStart && !byCallback && !boundedScope {
					t.Fatal("login retirement did not use a unique command or bounded exact provider lookup", name, p)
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
			t.Logf("query=%s Go-types=%v native-OIDs=%v binary-formats=%v first-synthetic-plan=%s", name, types, oids, formats, plan)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT deletion_query_sample"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		rows, _, _ = query(sql)
		count := 0
		for rows.Next() {
			values, err := rows.Values()
			if err != nil {
				rows.Close()
				t.Fatal("read provider deletion result", name, err)
			}
			count++
			switch sql {
			case prepareUnstartedProviderLoginSQL:
				number := strings.TrimPrefix(args[4].(string), "deletion-cost-login-start-")
				protocol := "oidc"
				lifetime := 10 * time.Minute
				if number == "20001" {
					protocol = "oauth2"
				} else if number == "20002" {
					protocol, lifetime = "saml", 5*time.Minute
				}
				if len(values) != 19 || values[18] != protocol {
					t.Fatal("login retirement preparation lost frozen protocol", name)
				}
				state := sha256.Sum256([]byte("deletion-cost-login-state-" + number))
				pkce := sha256.Sum256([]byte("deletion-cost-login-pkce-" + number))
				binding := sha256.Sum256([]byte("deletion-cost-login-binding-" + number))
				terminal := number == "16000" || number == "19601"
				repeats := 32
				if terminal {
					repeats = 8
				}
				if protocol == "saml" {
					if values[10] != nil || values[11] != nil || values[16] != false {
						t.Fatal("SAML retirement preparation acquired PKCE custody", name)
					}
				} else if values[10] != int64(1) || !bytes.Equal(values[11].([]byte), pkce[:]) || values[16] != !terminal {
					t.Fatal("PKCE retirement preparation lost exact verifier custody", name)
				}
				if values[0] != args[0] || values[1] != args[1] || values[2] != args[2] || values[3] != "2" || values[4] != "1" || values[5] != "1" || values[6] != args[4] || values[7] != "deletion-cost-login-callback-"+number ||
					values[8] != int64(1) || !bytes.Equal(values[9].([]byte), state[:]) || !bytes.Equal(values[12].([]byte), bytes.Repeat(binding[:], repeats)) ||
					(values[15] != nil) != terminal || !values[14].(time.Time).Equal(values[13].(time.Time).Add(lifetime)) {
					t.Fatal("login retirement preparation lost exact frozen custody", name)
				}
			case directoryLockDeletedProviderForSettlementSQL:
				if values[0] != args[2] {
					t.Fatal("directory settlement locked a different provider", name)
				}
			case prepareProviderDeletionSQL:
				if values[0] != "oidc" || values[1] != "3" || values[2] != "1" || !bytes.Equal(values[3].([]byte), []byte{1}) || values[4] != false {
					t.Fatal("provider deletion predecessor changed", name)
				}
			case applyProviderDeletionSQL:
				if values[0] != false || values[1] != "1" {
					t.Fatal("provider deletion CAS lost legal hold predecessor", name)
				}
			case readProviderDeletionReceiptSQL:
				if !bytes.Equal(values[0].([]byte), []byte{1}) {
					t.Fatal("provider deletion receipt lost exact effect binding", name)
				}
				if args[4] == "4" {
					if values[1] != nil || values[2] != nil {
						t.Fatal("stale aggregate unexpectedly recovered a receipt", name)
					}
				} else {
					digest := sha256.Sum256([]byte(strings.Replace(args[0].(string), "deletion-cost-command-", "deletion-cost-cascade-", 1)))
					if !bytes.Equal(values[1].([]byte), digest[:16]) || values[2] != "1" {
						t.Fatal("provider deletion receipt lost exact generation-one cascade", name)
					}
				}
			}
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil {
			t.Fatal("execute native provider deletion statement", name, err)
		}
		if sql == insertProviderDeletionConsumersSQL || sql == insertProviderDeletionCascadeSQL || sql == retireUnstartedProviderLoginSQL {
			count = int(rows.CommandTag().RowsAffected())
		}
		if count != want {
			t.Fatal("provider deletion statement returned wrong cardinality", name, count, want)
		}
		if sql == insertProviderDeletionConsumersSQL {
			var persisted int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM sso_providers.provider_deletion_consumers c
 JOIN jsonb_to_recordset($2::jsonb) AS p(id text,version bigint,fingerprint text)
 ON c.consumer_id=p.id AND c.contract_version=p.version AND c.contract_fingerprint=decode(p.fingerprint,'hex')
 WHERE c.cascade_id=$1 AND c.generation=1 AND c.state='pending'`, args...).Scan(&persisted); err != nil || persisted != want {
				t.Fatal("consumer batch did not persist exact pinned pending contracts", name, persisted, want, err)
			}
		}
		if sql == insertProviderDeletionCascadeSQL {
			var exact bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_cascades
 WHERE cascade_id=$1 AND command_id=$2 AND aggregate_version=4 AND organization_version=2 AND generation=1
 AND trigger_schema_version=1 AND trigger_event_id=$3 AND requested_at=$4 AND deadline=$5 AND legal_hold=$6 AND state='pending')`,
				args[0], args[1], args[4], args[5], args[6], args[7]).Scan(&exact); err != nil || !exact {
				t.Fatal("pending receipt lost exact scope, deadline or hold", name, err)
			}
		}
		if sql == applyProviderDeletionSQL && want == 1 {
			var version string
			var cascade, configuration []byte
			var enabled bool
			if err := tx.QueryRow(ctx, `SELECT metadata_version::text,deletion_cascade_id,metadata_configuration_envelope,enabled
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args[:3]...).Scan(&version, &cascade, &configuration, &enabled); err != nil || version != "4" || !bytes.Equal(cascade, args[6].([]byte)) || !bytes.Equal(configuration, []byte{2}) || enabled {
				t.Fatal("provider deletion CAS did not persist exact successor", name, err)
			}
		}
		if sql == retireUnstartedProviderLoginSQL {
			var completed, verifierAbsent bool
			var binding []byte
			if err := tx.QueryRow(ctx, `SELECT completed_at IS NOT NULL,verifier_envelope IS NULL,binding_envelope
 FROM sso_providers.login_transactions WHERE start_command_id=$1`, args[4]).Scan(&completed, &verifierAbsent, &binding); err != nil && !(err == pgx.ErrNoRows && want == 0 && args[4] == "deletion-cost-login-start-absent") {
				t.Fatal("inspect login retirement custody", name, err)
			}
			if want == 1 {
				if !completed || !verifierAbsent || !bytes.Equal(binding, args[7].([]byte)) {
					t.Fatal("login retirement did not persist exact terminal custody", name)
				}
			} else if args[4] != "deletion-cost-login-start-absent" {
				number := strings.TrimPrefix(args[4].(string), "deletion-cost-login-start-")
				terminal := number == "16000" || number == "19601"
				repeats := 32
				if terminal {
					repeats = 8
				}
				original := sha256.Sum256([]byte("deletion-cost-login-binding-" + number))
				if completed != terminal || verifierAbsent != (terminal || number == "20002") || !bytes.Equal(binding, bytes.Repeat(original[:], repeats)) {
					t.Fatal("rejected login retirement changed custody", name)
				}
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT deletion_query_sample; RELEASE SAVEPOINT deletion_query_sample"); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s SQL=%s; exact typed native bindings above; result/write rows=%d; five warm client executions after one warmup min=%s median=%s max=%s; timeout=1s; excludes EXPLAIN/setup/rollback/pool/coordinator/commit; new statements have no predecessor performance baseline", name, sql, want, elapsed[0], elapsed[2], elapsed[4])
}
