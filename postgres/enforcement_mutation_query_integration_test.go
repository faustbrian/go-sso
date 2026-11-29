//go:build integration

package postgres

import (
	"context"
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

// These schema-valid synthetic rows measure the five command-owned statements,
// not provider authentication, recovery authority, commit or contention latency.
func TestNativeEnforcementMutationQueryScale(t *testing.T) {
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
			t.Error("rollback enforcement statement fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321},
		ProviderCredentialsMigrationSource{Version: 322}, ProviderEnableMigrationSource{Version: 323},
		ProviderEnforcementMigrationSource{Version: 395}, RequiredEnforcementMigrationSource{Version: 396},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load production enforcement query schema", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install production enforcement query schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	const tenant, provider, recoveryUser, recoveryFactor = "enforcement-cost-hot", "enforcement-cost-provider", "enforcement-cost-user", "AAAAAAAAAAAAAAAAAAAAAA"
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,enabled,enablement_proof,enablement_credential_generation)
 SELECT CASE WHEN n<=16000 THEN $1::text ELSE 'enforcement-cost-cold-'||(1+(n-16001)%100)::text END,
 'enforcement-cost-org-'||CASE WHEN n<=16000 THEN n ELSE 1+(n-16001)/100 END::text,
 $2,sha256(convert_to('enforcement-cost-issuer-'||n::text,'UTF8')),decode('01','hex'),1,1,
 3,decode('01','hex'),1,true,decode('01','hex'),1 FROM generate_series(1,20000) n`, tenant, provider); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed dense and sparse provider keys", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,enabled,enablement_proof,enablement_credential_generation)
 SELECT $1,'enforcement-cost-org-16000','enforcement-cost-neighbor-'||n::text,
 sha256(convert_to('enforcement-cost-neighbor-issuer-'||n::text,'UTF8')),decode('01','hex'),1,1,
 3,decode('01','hex'),1,true,decode('01','hex'),1 FROM generate_series(1,64) n`, tenant); err != nil || tag.RowsAffected() != 64 {
		t.Fatal("seed dense same-organization provider competitors", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.credentials
 (tenant_id,organization_id,provider_id,generation,provider_version,envelope,credential_context)
 SELECT tenant_id,organization_id,provider_id,1,3,decode('01','hex'),decode('01','hex') FROM sso_providers.providers`); err != nil || tag.RowsAffected() != 20064 {
		t.Fatal("seed exact provider credential keys", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.enforcement_policies
 (tenant_id,organization_id,version,mode,recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version)
 SELECT tenant_id,organization_id,CASE WHEN substring(tenant_id||organization_id FROM '[0-9]+$')::int%2=0 THEN 8 ELSE 7 END,
 CASE WHEN substring(tenant_id||organization_id FROM '[0-9]+$')::int%2=0 THEN 'required' ELSE 'disabled' END,
 CASE WHEN substring(tenant_id||organization_id FROM '[0-9]+$')::int%2=0 THEN $1::text END,
 CASE WHEN substring(tenant_id||organization_id FROM '[0-9]+$')::int%2=0 THEN $2::text END,
 CASE WHEN substring(tenant_id||organization_id FROM '[0-9]+$')::int%2=0 THEN 2 END,
 CASE WHEN substring(tenant_id||organization_id FROM '[0-9]+$')::int%2=0 THEN 3 END
 FROM (SELECT DISTINCT tenant_id,organization_id FROM sso_providers.providers) scopes`, recoveryUser, recoveryFactor); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed alternating disabled/required policy predecessors", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.credentials;
 ANALYZE sso_providers.enforcement_policies; SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense, sparse, required, denseProviders int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id=$1),
 count(*) FILTER(WHERE tenant_id='enforcement-cost-cold-1'),count(*) FILTER(WHERE mode='required'),
 (SELECT count(*) FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id='enforcement-cost-org-16000'),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'column',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','credentials','enforcement_policies') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'definition',pg_get_indexdef(i.indexrelid),'usable',i.indisvalid AND i.indisready) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','credentials','enforcement_policies'))
 FROM sso_providers.enforcement_policies`, tenant).Scan(&engine, &total, &dense, &sparse, &required, &denseProviders, &columns, &indexes); err != nil || total != 20000 || dense != 16000 || sparse != 40 || required != 10000 || denseProviders != 65 {
		t.Fatal("inspect enforcement statement distribution", total, dense, sparse, required, denseProviders, err)
	}
	t.Logf("PostgreSQL=%s policies=20000 providers/credentials=20064 each; dense tenant=%d policies and target organization=%d providers; 100 sparse tenants with 40 policies and one provider per organization, required=%d; actual-column-types=%s actual-indexes=%s; normal planner, refreshed statistics, isolated connection, no competing locks; synthetic statement costs only", engine, dense, denseProviders, required, columns, indexes)
	deadline := time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour)
	for _, scope := range []struct {
		name, tenant, disabled, required string
	}{
		{"dense", tenant, "enforcement-cost-org-15999", "enforcement-cost-org-16000"},
		{"sparse", "enforcement-cost-cold-1", "enforcement-cost-org-39", "enforcement-cost-org-40"},
	} {
		providerArgs := []any{scope.tenant, scope.required, provider, "3", "1", deadline}
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/provider", enforcementActivationProviderSQL, providerArgs, true)
		for _, mismatch := range []struct {
			name  string
			index int
			value any
		}{
			{"organization", 1, "enforcement-cost-org-20001"}, {"provider", 2, "other-provider"},
			{"provider-version", 3, "4"}, {"credential-generation", 4, "2"}, {"expired", 5, deadline.Add(-2 * time.Hour)},
		} {
			args := slices.Clone(providerArgs)
			args[mismatch.index] = mismatch.value
			measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/provider-"+mismatch.name, enforcementActivationProviderSQL, args, false)
		}
		stage := []any{scope.tenant, scope.disabled, "7", "8", recoveryUser, recoveryFactor, "2", "3"}
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/activate", stageEnforcementActivationSQL, stage, true)
		staleStage := slices.Clone(stage)
		staleStage[2] = "6"
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/activate-stale", stageEnforcementActivationSQL, staleStage, false)
		wrongMode := slices.Clone(stage)
		wrongMode[1], wrongMode[2], wrongMode[3] = scope.required, "8", "9"
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/activate-required", stageEnforcementActivationSQL, wrongMode, false)
		check := []any{scope.tenant, scope.required, "8", recoveryUser, recoveryFactor, "2", "3"}
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/activation-record", checkEnforcementActivationSQL, check, true)
		for index := 2; index < len(check); index++ {
			args := slices.Clone(check)
			if index == 3 || index == 4 {
				args[index] = "other-binding"
			} else {
				args[index] = "99"
			}
			measureEnforcementMutationStatement(t, ctx, tx, fmt.Sprintf("%s/activation-record-mismatch-%d", scope.name, index), checkEnforcementActivationSQL, args, false)
		}
		disable := []any{scope.tenant, scope.required, "8", "9"}
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/disable", emergencyDisablePolicySQL, disable, true)
		staleDisable := slices.Clone(disable)
		staleDisable[2] = "7"
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/disable-stale", emergencyDisablePolicySQL, staleDisable, false)
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/disable-disabled", emergencyDisablePolicySQL, []any{scope.tenant, scope.disabled, "7", "8"}, false)
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/disabled-record", emergencyDisabledRecordSQL, []any{scope.tenant, scope.disabled, "7"}, true)
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/disabled-record-stale", emergencyDisabledRecordSQL, []any{scope.tenant, scope.disabled, "6"}, false)
		measureEnforcementMutationStatement(t, ctx, tx, scope.name+"/disabled-record-required", emergencyDisabledRecordSQL, []any{scope.tenant, scope.required, "8"}, false)
	}
	for _, absent := range []struct{ name, tenant, organization string }{
		{"absent-organization", tenant, "enforcement-cost-org-20001"},
		{"foreign-scope", "enforcement-cost-cold-1", "enforcement-cost-org-16000"},
		{"absent-tenant", "enforcement-cost-absent", "enforcement-cost-org-16000"},
	} {
		measureEnforcementMutationStatement(t, ctx, tx, absent.name+"/provider", enforcementActivationProviderSQL, []any{absent.tenant, absent.organization, provider, "3", "1", deadline}, false)
		measureEnforcementMutationStatement(t, ctx, tx, absent.name+"/activate", stageEnforcementActivationSQL, []any{absent.tenant, absent.organization, "7", "8", recoveryUser, recoveryFactor, "2", "3"}, false)
		measureEnforcementMutationStatement(t, ctx, tx, absent.name+"/activation-record", checkEnforcementActivationSQL, []any{absent.tenant, absent.organization, "8", recoveryUser, recoveryFactor, "2", "3"}, false)
		measureEnforcementMutationStatement(t, ctx, tx, absent.name+"/disable", emergencyDisablePolicySQL, []any{absent.tenant, absent.organization, "8", "9"}, false)
		measureEnforcementMutationStatement(t, ctx, tx, absent.name+"/disabled-record", emergencyDisabledRecordSQL, []any{absent.tenant, absent.organization, "7"}, false)
	}
}

type enforcementMutationQueryPlan struct {
	Node            string                         `json:"Node Type"`
	Relation        string                         `json:"Relation Name,omitempty"`
	Index           string                         `json:"Index Name,omitempty"`
	IndexCond       string                         `json:"Index Cond,omitempty"`
	RecheckCond     string                         `json:"Recheck Cond,omitempty"`
	Filter          string                         `json:"Filter,omitempty"`
	Rows            float64                        `json:"Actual Rows"`
	Loops           float64                        `json:"Actual Loops"`
	Filtered        float64                        `json:"Rows Removed by Filter"`
	JoinFiltered    float64                        `json:"Rows Removed by Join Filter"`
	SharedHit       int                            `json:"Shared Hit Blocks"`
	SharedRead      int                            `json:"Shared Read Blocks"`
	SharedDirtied   int                            `json:"Shared Dirtied Blocks"`
	SharedWritten   int                            `json:"Shared Written Blocks"`
	HeapFetches     int                            `json:"Heap Fetches"`
	ExactHeap       int                            `json:"Exact Heap Blocks"`
	LossyHeap       int                            `json:"Lossy Heap Blocks"`
	RecheckFiltered float64                        `json:"Rows Removed by Index Recheck"`
	TempRead        int                            `json:"Temp Read Blocks"`
	TempWritten     int                            `json:"Temp Written Blocks"`
	Plans           []enforcementMutationQueryPlan `json:"Plans,omitempty"`
}

func measureEnforcementMutationStatement(t *testing.T, ctx context.Context, tx pgx.Tx, name, sql string, args []any, want bool) {
	t.Helper()
	write := sql == stageEnforcementActivationSQL || sql == emergencyDisablePolicySQL
	predecessor := enforcementMutationPolicySnapshot(t, ctx, tx, args[:2])
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	var elapsed []time.Duration
	for sample := range 6 {
		if _, err := tx.Exec(ctx, "SAVEPOINT enforcement_query_sample"); err != nil {
			t.Fatal(err)
		}
		rows, oids, formats := samlLogoutRelayQueryRows(t, ctx, tx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql, args)
		for i, value := range args {
			wantOID := uint32(pgtype.TextOID)
			if _, ok := value.(time.Time); ok {
				wantOID = pgtype.TimestamptzOID
			}
			if oids[i] != wantOID || formats[i] != pgtype.BinaryFormatCode {
				t.Fatal("command statement changed native parameter profile", name, i, oids, formats)
			}
		}
		wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain exact native enforcement statement", name, err)
		}
		var plans []struct {
			Plan      enforcementMutationQueryPlan `json:"Plan"`
			Planning  float64                      `json:"Planning Time"`
			Execution float64                      `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode enforcement query plan", name, err)
		}
		clear(wire)
		root := plans[0].Plan
		if root.SharedHit+root.SharedRead > 64 || root.TempRead != 0 || root.TempWritten != 0 {
			t.Fatal("exact enforcement statement exceeded bounded pages", name, root)
		}
		var inspect func(enforcementMutationQueryPlan)
		inspect = func(p enforcementMutationQueryPlan) {
			if p.Rows*p.Loops > 1 || p.Filtered*p.Loops > 1 || p.JoinFiltered*p.Loops > 1 || p.HeapFetches > 1 || p.RecheckFiltered != 0 {
				t.Fatal("exact enforcement query examined growing work", name, p)
			}
			if p.SharedHit+p.SharedRead > 64 || p.TempRead != 0 || p.TempWritten != 0 {
				t.Fatal("enforcement plan node exceeded bounded pages", name, p)
			}
			if strings.Contains(p.Node, "Scan") && p.Relation != "" {
				access := p
				if p.Node == "Bitmap Heap Scan" {
					// A unique-key bitmap probe is the same bounded lookup only
					// when it directly feeds this heap, without AND/OR combinations
					// or lossy pages that could conceal a wider examination.
					if len(p.Plans) != 1 || p.Plans[0].Node != "Bitmap Index Scan" ||
						p.Plans[0].Index != p.Relation+"_pkey" || p.LossyHeap != 0 || p.ExactHeap > 1 {
						t.Fatal("enforcement bitmap heap lost its single exact primary-key probe", name, p)
					}
					access = p.Plans[0]
				}
				keys := strings.Contains(access.IndexCond, "tenant_id") && strings.Contains(access.IndexCond, "organization_id")
				if p.Relation == "providers" || p.Relation == "credentials" {
					keys = keys && strings.Contains(access.IndexCond, "provider_id")
				}
				// An empty tenant can choose another installed tenant-prefix index,
				// but cannot visit or filter even one tuple through that exception.
				emptyTenant := args[0] == "enforcement-cost-absent" && strings.Contains(access.IndexCond, "tenant_id") && p.Rows*p.Loops == 0 && p.Filtered*p.Loops == 0
				// The provider has no candidate rows in these two known-empty
				// organization scopes. A two-key probe is equivalent only if the
				// trace confirms the provider residual and no examined tuples.
				emptyOrganization := (args[1] == "enforcement-cost-org-20001" || strings.HasPrefix(name, "foreign-scope/")) &&
					(p.Relation == "providers" || p.Relation == "credentials") &&
					strings.Contains(access.IndexCond, "tenant_id") && strings.Contains(access.IndexCond, "organization_id") &&
					strings.Contains(p.Filter, "provider_id") && (p.Rows+p.Filtered)*p.Loops == 0 && p.SharedHit+p.SharedRead <= 8
				// Sparse organizations deliberately have one provider. A two-key
				// lookup remains bounded only with the provider predicate and
				// measured examination within that fixture's cardinality.
				sparseProvider := strings.HasPrefix(name, "sparse/") && p.Relation == "providers" &&
					strings.Contains(access.IndexCond, "tenant_id") && strings.Contains(access.IndexCond, "organization_id") &&
					strings.Contains(p.Filter, "provider_id") && (p.Rows+p.Filtered)*p.Loops <= 2
				if access.Index == "" || (!keys && !emptyTenant && !emptyOrganization && !sparseProvider) {
					t.Fatal("enforcement query lost its exact scoped index access", name, p)
				}
			}
			for _, child := range p.Plans {
				inspect(child)
			}
		}
		inspect(root)
		if sample == 0 {
			safe, err := json.Marshal(plans)
			if err != nil {
				t.Fatal("encode sanitized enforcement plan", err)
			}
			t.Logf("query=%s Go-types=%v native-OIDs=%v binary-formats=%v synthetic-bindings=%v first-sanitized-plan=%s", name, types, oids, formats, args, safe)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT enforcement_query_sample"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		rows, _, _ = samlLogoutRelayQueryRows(t, ctx, tx, sql, args)
		actual := false
		if write {
			for rows.Next() {
				rows.Close()
				t.Fatal("enforcement mutation unexpectedly returned rows", name)
			}
			rows.Close()
			count := rows.CommandTag().RowsAffected()
			if count > 1 {
				t.Fatal("enforcement mutation touched more than its scoped predecessor", name, count)
			}
			actual = count == 1
		} else if sql == enforcementActivationProviderSQL {
			if rows.Next() {
				if err := rows.Scan(&actual); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				if rows.Next() {
					rows.Close()
					t.Fatal("provider fence returned multiple rows", name)
				}
			}
			rows.Close()
		} else {
			if !rows.Next() {
				rows.Close()
				t.Fatal("policy EXISTS did not return its scalar", name, rows.Err())
			}
			if err := rows.Scan(&actual); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if rows.Next() {
				rows.Close()
				t.Fatal("policy EXISTS returned multiple rows", name)
			}
			rows.Close()
		}
		took := time.Since(started)
		if err := rows.Err(); err != nil || actual != want {
			t.Fatal("native enforcement statement returned wrong result", name, actual, want, err)
		}
		if write {
			if want {
				var check string
				var checkArgs []any
				if sql == stageEnforcementActivationSQL {
					check, checkArgs = checkEnforcementActivationSQL, append(append([]any{}, args[:2]...), args[3:]...)
				} else {
					check, checkArgs = emergencyDisabledRecordSQL, []any{args[0], args[1], args[3]}
				}
				checkRows, _, _ := samlLogoutRelayQueryRows(t, ctx, tx, check, checkArgs)
				persisted, err := pgx.CollectExactlyOneRow(checkRows, pgx.RowTo[bool])
				if err != nil || !persisted {
					t.Fatal("mutation did not persist its exact successor bindings", name, err)
				}
			} else if enforcementMutationPolicySnapshot(t, ctx, tx, args[:2]) != predecessor {
				t.Fatal("no-effect mutation changed its predecessor", name)
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT enforcement_query_sample; RELEASE SAVEPOINT enforcement_query_sample"); err != nil {
			t.Fatal(err)
		}
		if enforcementMutationPolicySnapshot(t, ctx, tx, args[:2]) != predecessor {
			t.Fatal("query sample retained a mutated policy", name)
		}
	}
	slices.Sort(elapsed)
	t.Logf("query=%s SQL=%s; Work TEXT OID25/binary1, microsecond time.Time OID1184/binary1 where present; result=%t; five warm client executions after one warmup min=%s median=%s max=%s; timeout=1s; excludes EXPLAIN, setup, rollback, pool/coordinator/commit; no predecessor query exists for this new command statement", name, sql, want, elapsed[0], elapsed[2], elapsed[4])
}

func enforcementMutationPolicySnapshot(t *testing.T, ctx context.Context, tx pgx.Tx, scope []any) string {
	t.Helper()
	var snapshot string
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT jsonb_build_array(version::text,mode,recovery_user_id,recovery_totp_id,recovery_totp_version::text,recovery_factor_authority_version::text)::text
 FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2),'absent')`, scope...).Scan(&snapshot); err != nil {
		t.Fatal("inspect exact policy predecessor", err)
	}
	return snapshot
}
