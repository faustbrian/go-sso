//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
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

// Native row shapes, FKs and custody triggers are retained. Synthetic command
// claims are fixture owners, not evidence of authenticated issuance. This
// compares candidate-page statements, not scope admission or session probes.
func TestNativeProviderDeletionSessionInventoryQueryScale(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	conn := samlSubjectQueryDatabase(t, ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rollback := func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := tx.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
			t.Error("rollback inventory query fixture", err)
		}
	}
	t.Cleanup(rollback)
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, ProviderMigrationSource{Version: 320},
		ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 323},
		LoginTransactionMigrationSource{Version: 324},
		ProviderProtocolMigrationSource{Version: 330, ValidationVersion: 331},
		LoginTransactionProtocolMigrationSource{Version: 332, ValidationVersion: 333},
		ProviderSAMLProtocolMigrationSource{Version: 334, ValidationVersion: 335},
		LoginTransactionSAMLProtocolMigrationSource{Version: 336, ValidationVersion: 337},
		SAMLIDPConfirmationMigrationSource{Version: 825},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native inventory schema", err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native inventory schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,protocol)
 SELECT CASE WHEN tenant=0 THEN 'inventory-hot' ELSE 'inventory-cold-'||tenant::text END,'inventory-org',
 'inventory-provider-'||provider::text,sha256(convert_to('inventory-issuer-'||tenant::text||'-'||provider::text,'UTF8')),
 decode('01','hex'),1,1,'saml' FROM generate_series(0,100) tenant CROSS JOIN generate_series(0,7) provider`); err != nil || tag.RowsAffected() != 808 {
		t.Fatal("seed actual provider foreign-key owners", err)
	}
	const population = `SELECT n,
 CASE WHEN n<=16000 THEN 'inventory-hot' ELSE 'inventory-cold-'||(1+(n-16001)%100)::text END AS tenant,
 CASE WHEN n<=16000 THEN n%8 ELSE ((n-16001)/100)%2 END AS provider FROM generate_series(1,20000) n`
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.login_transactions
 (tenant_id,organization_id,provider_id,provider_version,credential_generation,mapping_version,start_command_id,callback_command_id,
 protocol,state_key_version,state_digest,pkce_key_version,pkce_commitment,binding_envelope,verifier_envelope,issued_at,expires_at,completed_at)
 SELECT tenant,'inventory-org','inventory-provider-'||provider::text,2,1,1,
 'inventory-start-'||lpad(n::text,8,'0'),'inventory-callback-'||lpad(n::text,8,'0'),'saml',1,
 sha256(convert_to('inventory-state-'||n::text,'UTF8')),NULL,NULL,
 convert_to(repeat('a',CASE WHEN n%3=0 THEN 256 ELSE 1024 END),'UTF8'),NULL,
 statement_timestamp()-interval '1 minute',statement_timestamp()+interval '4 minutes',
 CASE WHEN n%3=0 THEN statement_timestamp()-interval '30 seconds' END FROM (`+population+`) p`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed native pending and completed SP custody", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(n+offset_id),32,'0'),'hex'),tenant,purpose,
 sha256(convert_to('inventory-command-'||(n+offset_id)::text,'UTF8')),1,decode('01','hex')
 FROM (`+population+`) p CROSS JOIN (VALUES
 (0,'identity.sso.saml-idp-prepare'),(100000,'identity.sso.saml-idp-init')) commands(offset_id,purpose)
 WHERE offset_id=0 OR n%3=0`); err != nil || tag.RowsAffected() != 26666 {
		t.Fatal("seed original IdP arrival and completion command claims", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims`); err != nil || tag.RowsAffected() != 26666 {
		t.Fatal("seed native IdP command FK owners", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.saml_idp_confirmations
 (tenant_id,organization_id,provider_id,user_id,confirmation_id,binding_envelope,confirmation_key_version,browser_digest,form_digest,issued_at,expires_at)
 SELECT tenant,'inventory-org','inventory-provider-'||provider::text,'inventory-user-'||(n%200)::text,
 decode(lpad(to_hex(n),32,'0'),'hex'),convert_to(repeat('b',2048),'UTF8'),1,
 sha256(convert_to('inventory-browser-'||n::text,'UTF8')),sha256(convert_to('inventory-form-'||n::text,'UTF8')),
 statement_timestamp()-interval '1 minute',statement_timestamp()+interval '4 minutes' FROM (`+population+`) p`); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed native pending IdP custody", err)
	}
	if tag, err := tx.Exec(ctx, `UPDATE sso_providers.saml_idp_confirmations c
 SET completed_at=c.issued_at+interval '30 seconds',completion_command_id=decode(lpad(to_hex(n+100000),32,'0'),'hex'),
 binding_envelope=NULL,confirmation_key_version=NULL,browser_digest=NULL,form_digest=NULL
 FROM (`+population+`) p WHERE n%3=0 AND c.tenant_id=p.tenant AND c.confirmation_id=decode(lpad(to_hex(n),32,'0'),'hex')`); err != nil || tag.RowsAffected() != 6666 {
		t.Fatal("complete IdP rows through the real custody transition trigger", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.login_transactions; ANALYZE sso_providers.saml_idp_confirmations`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit native rows before actual concurrent index builds", err)
	}
	var engine string
	var spRows, idpRows, spHot, idpHot, spPending, idpPending int
	var oldBytes int64
	var columns, oldIndexes []byte
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT count(*) FROM sso_providers.login_transactions),(SELECT count(*) FROM sso_providers.saml_idp_confirmations),
 (SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id='inventory-hot'),
 (SELECT count(*) FROM sso_providers.saml_idp_confirmations WHERE tenant_id='inventory-hot'),
 (SELECT count(*) FROM sso_providers.login_transactions WHERE completed_at IS NULL),
 (SELECT count(*) FROM sso_providers.saml_idp_confirmations WHERE completed_at IS NULL),
 pg_indexes_size('sso_providers.login_transactions')+pg_indexes_size('sso_providers.saml_idp_confirmations'),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('login_transactions','saml_idp_confirmations') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('login_transactions','saml_idp_confirmations'))`).Scan(
		&engine, &spRows, &idpRows, &spHot, &idpHot, &spPending, &idpPending, &oldBytes, &columns, &oldIndexes); err != nil || spRows != 20000 || idpRows != 20000 || spHot != 16000 || idpHot != 16000 || spPending != 13334 || idpPending != 13334 {
		t.Fatal("inspect actual native inventory distribution", spRows, idpRows, spHot, idpHot, spPending, idpPending, err)
	}
	t.Logf("PostgreSQL=%s; each stream=20000 rows, hot tenant=16000 across eight providers (selected=2000), 100 sparse tenants=40 rows across two providers (selected=20); pending=13334 completed=6666; SP envelopes=256/1024 bytes, IdP pending envelopes=2048 bytes; native FKs/triggers and all old indexes retained; column-types=%s old-indexes=%s", engine, columns, oldIndexes)
	baseline := make(map[string]providerDeletionInventoryMeasurement)
	for _, stage := range []string{"old", "indexed"} {
		if stage == "indexed" {
			// These are the production nontransactional concurrent statements,
			// not simplified CREATE INDEX substitutes inside the fixture tx.
			if _, err := conn.Exec(ctx, "SET lock_timeout='1s'; SET statement_timeout='0'"); err != nil {
				t.Fatal(err)
			}
			history, err := (ProviderDeletionSessionInventoryMigrationSource{SPVersion: 834, SAMLIDPVersion: 835}).Load(ctx)
			if err != nil || len(history) != 2 {
				t.Fatal("load production inventory indexes", err)
			}
			for _, step := range history {
				started := time.Now()
				if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("build exact concurrent inventory index", err)
				}
				t.Logf("index-build=%s elapsed=%s; includes concurrent build only, isolated writes", step.UpSQL(), time.Since(started))
			}
			if _, err := conn.Exec(ctx, "RESET statement_timeout; RESET lock_timeout"); err != nil {
				t.Fatal(err)
			}
			var spBytes, idpBytes, newBytes int64
			var ready bool
			if err := conn.QueryRow(ctx, `SELECT
 pg_relation_size('sso_providers.login_transactions_deletion_inventory_idx'),
 pg_relation_size('sso_providers.saml_idp_confirmations_deletion_inventory_idx'),
 pg_indexes_size('sso_providers.login_transactions')+pg_indexes_size('sso_providers.saml_idp_confirmations'),
 (SELECT count(*)=2 AND bool_and(indisvalid AND indisready) FROM pg_index
 WHERE indexrelid IN ('sso_providers.login_transactions_deletion_inventory_idx'::regclass,'sso_providers.saml_idp_confirmations_deletion_inventory_idx'::regclass))`).Scan(&spBytes, &idpBytes, &newBytes, &ready); err != nil || !ready || spBytes <= 0 || idpBytes <= 0 || newBytes-oldBytes != spBytes+idpBytes {
				t.Fatal("measure valid candidate indexes and incremental retained bytes", spBytes, idpBytes, oldBytes, newBytes, ready, err)
			}
			t.Logf("retained-index-bytes old=%d new=%d incremental=%d (SP=%d IdP=%d); additive indexes, old indexes retained; measured only at 20000 rows per stream, no growth/write/WAL extrapolation", oldBytes, newBytes, newBytes-oldBytes, spBytes, idpBytes)
		}
		tx, err = conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'"); err != nil {
			t.Fatal(err)
		}
		for _, stream := range []struct {
			name, sql, index string
			idp              bool
		}{
			{"SP", providerDeletionSessionSPPageSQL, "login_transactions_deletion_inventory_idx", false},
			{"IdP", providerDeletionSessionIDPPageSQL, "saml_idp_confirmations_deletion_inventory_idx", true},
		} {
			for _, test := range []struct {
				name, tenant, org, provider string
				after                       int
			}{
				{"dense-first", "inventory-hot", "inventory-org", "inventory-provider-0", 0},
				{"dense-deep", "inventory-hot", "inventory-org", "inventory-provider-0", 15920},
				{"dense-exhausted", "inventory-hot", "inventory-org", "inventory-provider-0", 20000},
				{"sparse-first", "inventory-cold-1", "inventory-org", "inventory-provider-0", 0},
				{"sparse-deep", "inventory-cold-1", "inventory-org", "inventory-provider-0", 19401},
				{"sparse-exhausted", "inventory-cold-1", "inventory-org", "inventory-provider-0", 20000},
				{"missing-tenant", "inventory-absent", "inventory-org", "inventory-provider-0", 0},
				{"missing-organization", "inventory-hot", "inventory-absent", "inventory-provider-0", 0},
				{"missing-provider", "inventory-hot", "inventory-org", "inventory-absent", 0},
			} {
				var after any = ""
				if test.after > 0 {
					after = fmt.Sprintf("inventory-start-%08d", test.after)
				}
				if stream.idp {
					after = []byte{}
					if test.after > 0 {
						after = providerDeletionInventoryNativeKey(test.after)
					}
				}
				args := []any{test.tenant, test.org, test.provider, after, int32(9)}
				want := make([]int, 0, 9)
				for n := test.after + 1; n <= 20000 && len(want) < 9; n++ {
					tenant, provider := "inventory-hot", n%8
					if n > 16000 {
						tenant, provider = fmt.Sprintf("inventory-cold-%d", 1+(n-16001)%100), ((n-16001)/100)%2
					}
					if tenant == test.tenant && test.org == "inventory-org" && test.provider == fmt.Sprintf("inventory-provider-%d", provider) {
						want = append(want, n)
					}
				}
				name := stream.name + "/" + test.name
				measured := measureProviderDeletionInventoryPage(t, ctx, tx, stage+"/"+name, stream.sql, stream.index, args, stream.idp, stage == "indexed", want)
				if stage == "old" {
					baseline[name] = measured
				} else {
					old := baseline[name]
					t.Logf("comparison=%s rows=%d old-path=%s new-path=%s old-work=%.0f new-work=%.0f old-root-buffers=%d new-root-buffers=%d old-warm-median=%s new-warm-median=%s", name, len(want), old.path, measured.path, old.work, measured.work, old.buffers, measured.buffers, old.median, measured.median)
				}
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("finish native inventory measurement stage", err)
		}
	}
	t.Log("Same normal planner and warmed workload before/after additive indexes; no concurrent load. Measures statement result order, access work, buffers, client timings and index bytes, not original issuance, session probes, scope preflight, full operation query count, commit, production latency or concurrent-build rollout exposure")
}

func providerDeletionInventoryNativeKey(n int) []byte {
	key := make([]byte, 16)
	binary.BigEndian.PutUint64(key[8:], uint64(n))
	return key
}

type providerDeletionInventoryMeasurement struct {
	path    string
	work    float64
	buffers int
	median  time.Duration
}

func measureProviderDeletionInventoryPage(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql, index string, args []any, idp, indexed bool, want []int) providerDeletionInventoryMeasurement {
	t.Helper()
	description, err := tx.Conn().Prepare(ctx, "", sql)
	if err != nil {
		t.Fatal("describe native inventory page", name, err)
	}
	var builder pgx.ExtendedQueryBuilder
	if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
		t.Fatal("encode actual pgx inventory bindings", name, err)
	}
	wantOIDs := []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.Int8OID}
	wantFormats := []int16{pgtype.TextFormatCode, pgtype.TextFormatCode, pgtype.TextFormatCode, pgtype.TextFormatCode, pgtype.BinaryFormatCode}
	if idp {
		wantOIDs[3], wantFormats[3] = pgtype.ByteaOID, pgtype.BinaryFormatCode
	}
	if _, ok := args[4].(int32); !ok || !slices.Equal(description.ParamOIDs, wantOIDs) || !slices.Equal(builder.ParamFormats, wantFormats) {
		t.Fatal("inventory page native binding profile changed", name, fmt.Sprintf("%T", args[4]), description.ParamOIDs, builder.ParamFormats)
	}
	query := func(statement string) pgx.Rows {
		return pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, statement, builder.ParamValues, description.ParamOIDs, builder.ParamFormats, nil))
	}
	var result providerDeletionInventoryMeasurement
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		wire, err := pgx.CollectExactlyOneRow(query("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql), pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain exact inventory page", name, err)
		}
		var plans []struct {
			Plan      enforcementMutationQueryPlan `json:"Plan"`
			Planning  float64                      `json:"Planning Time"`
			Execution float64                      `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode inventory page plan", name, err)
		}
		clear(wire)
		var paths []string
		var work float64
		foundIndex := false
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			if p.Relation != "" && strings.Contains(p.Node, "Scan") {
				paths = append(paths, p.Node+":"+p.Index)
				work += (p.Rows + p.Filtered + p.RecheckFiltered) * p.Loops
			}
			if indexed {
				if p.Rows*p.Loops > 9 || p.Filtered*p.Loops > 0 || p.JoinFiltered*p.Loops > 0 || p.RecheckFiltered*p.Loops > 0 || p.SharedHit+p.SharedRead > 256 || p.TempRead != 0 || p.TempWritten != 0 || p.Node == "Sort" {
					t.Fatal("inventory page examined growing work despite full keyset index", name, p)
				}
				if p.Relation != "" && strings.Contains(p.Node, "Scan") {
					key := "start_command_id"
					if idp {
						key = "confirmation_id"
					}
					if p.Index == index {
						if !strings.Contains(p.IndexCond, "tenant_id") || !strings.Contains(p.IndexCond, "organization_id") || !strings.Contains(p.IndexCond, "provider_id") || !strings.Contains(p.IndexCond, key) {
							t.Fatal("inventory index lost its complete provider/native-cursor bounds", name, p)
						}
						foundIndex = true
					} else if p.Index == "" || len(want) > 0 {
						t.Fatal("nonempty inventory page lost its bounded provider/native-cursor index", name, p)
					}
				}
			}
			for _, child := range p.Plans {
				inspect(child)
			}
		}
		inspect(plans[0].Plan)
		// An exhausted range may legitimately use an older index that proves
		// absence without examining rows. Do not force a planner preference.
		if indexed && len(want) > 0 && !foundIndex {
			t.Fatal("indexed page never accessed its provider/native-key index", name)
		}
		if sample == 0 {
			result.path, result.work, result.buffers = strings.Join(paths, ","), work, plans[0].Plan.SharedHit+plans[0].Plan.SharedRead
			plan, err := json.Marshal(plans)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("query=%s SQL=%s Go-bindings=(%T,%T,%T,%T,%T) OIDs=%v formats=%v first-plan=%s", name, sql, args[0], args[1], args[2], args[3], args[4], description.ParamOIDs, builder.ParamFormats, plan)
		}
		started := time.Now()
		rows := query(sql)
		count := 0
		for rows.Next() {
			if count >= len(want) {
				rows.Close()
				t.Fatal("inventory page returned an extra source row", name)
			}
			n := want[count]
			if idp {
				var confirmation, completion []byte
				var user string
				if err := rows.Scan(&confirmation, &completion, &user); err != nil || !bytes.Equal(confirmation, providerDeletionInventoryNativeKey(n)) || user != fmt.Sprintf("inventory-user-%d", n%200) {
					rows.Close()
					t.Fatal("IdP page changed exact native key order or recipient", name, n, err)
				}
				var expected []byte
				if n%3 == 0 {
					expected = providerDeletionInventoryNativeKey(n + 100000)
				}
				if !bytes.Equal(completion, expected) {
					rows.Close()
					t.Fatal("IdP page lost original pending/completed issuance distinction", name, n)
				}
			} else {
				var start, callback, protocol string
				if err := rows.Scan(&start, &callback, &protocol); err != nil || start != fmt.Sprintf("inventory-start-%08d", n) || callback != fmt.Sprintf("inventory-callback-%08d", n) || protocol != "saml" {
					rows.Close()
					t.Fatal("SP page changed exact native key order, callback or protocol", name, n, err)
				}
			}
			count++
		}
		rows.Close()
		took := time.Since(started)
		if err := rows.Err(); err != nil || count != len(want) {
			t.Fatal("wrong native inventory page cardinality", name, count, len(want), err)
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
	}
	slices.Sort(elapsed)
	result.median = elapsed[2]
	t.Logf("query=%s returned=%d; five warm client executions after one warmup min=%s median=%s max=%s; statement timeout=2s; excludes EXPLAIN, setup, pool acquisition, session probes and commit", name, len(want), elapsed[0], elapsed[2], elapsed[4])
	return result
}
