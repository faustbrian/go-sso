//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"sort"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This measures the exact issuance policy statement, not capability issuance
// or total UI latency. Synthetic policies supply storage cardinality only;
// they are never presented as organization or recovery authority.
func TestNativeBreakGlassIssuePolicyQueryScale(t *testing.T) {
	f, providers, _ := newProviderFixture(t)
	installProviderEnforcement(t, f)
	providers = withProviderEnforcement(t, providers)
	registration := providerRequest(t, "https://break-glass-policy-cost.example.com", "break-glass-policy-cost")
	if created, err := providers.ProviderRegisterOidc(f.ctx, registration); err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("register genuine policy owner for exact issuance read", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='10s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.enforcement_policies SET version=37 WHERE tenant_id='org-test-basic';
INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode)
SELECT CASE WHEN n<=10000 THEN 'org-test-basic' ELSE 'break-glass-cold-'||(n%1000)::text END,
 'break-glass-org-'||n::text,n+100,'disabled' FROM generate_series(1,20000) n`); err != nil {
		t.Fatal("populate bounded policy-only storage corpus", err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) VALUES('org-test-other',$1,73,'disabled')`, registration.OrganizationID); err != nil {
		t.Fatal("install same organization in another tenant", err)
	}
	if _, err := tx.Exec(f.ctx, `ANALYZE sso_providers.enforcement_policies`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var policies, hot int
	var columns, indexes []byte
	if err := tx.QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id='org-test-basic') FROM sso_providers.enforcement_policies`).Scan(&engine, &policies, &hot); err != nil || policies != 20002 || hot != 10001 {
		t.Fatal("policy cost corpus cardinality differs", policies, hot, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT
 (SELECT jsonb_agg(jsonb_build_object('column',attname,'type',format_type(atttypid,atttypmod)) ORDER BY attnum) FROM pg_attribute WHERE attrelid='sso_providers.enforcement_policies'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(indexrelid),'valid',indisvalid,'ready',indisready)) FROM pg_index WHERE indrelid='sso_providers.enforcement_policies'::regclass)`).Scan(&columns, &indexes); err != nil {
		t.Fatal("inspect actual policy types and usable indexes", err)
	}
	t.Logf("isolated PostgreSQL=%s rollback-only policies=%d dense-tenant=%d; 1000 sparse tenants have ten policies each; no concurrent load or forced planner settings; actual columns=%s indexes=%s", engine, policies, hot, columns, indexes)
	t.Log("new exact point query has no predecessor; statement measurements include client work but not issuance, Apply or final Commit latency; the production caller owns one read in Apply and one in final Commit")
	for _, partition := range []struct {
		name, tenant, organization, want string
	}{
		{"dense-genuine", "org-test-basic", registration.OrganizationID, "37"},
		{"same-organization-other-tenant", "org-test-other", registration.OrganizationID, "73"},
		{"dense-known", "org-test-basic", "break-glass-org-9999", "10099"},
		{"sparse-known", "break-glass-cold-1", "break-glass-org-10001", "10101"},
		{"missing-organization", "org-test-basic", "missing", ""},
		{"missing-tenant", "missing", registration.OrganizationID, ""},
	} {
		t.Run(partition.name, func(t *testing.T) {
			query := providerQuery{tracedQuery: tracedQuery{sql: ssopg.BreakGlassIssuePolicyQueryForTest, args: []any{partition.tenant, partition.organization}}}
			query = nativeProviderGrantRevocationWireBindings(t, f, tx, query)
			if len(query.oids) != 2 || query.oids[0] != 25 || query.oids[1] != 25 {
				t.Fatal("two native Go strings did not retain PostgreSQL text bindings", query.oids)
			}
			var elapsed []time.Duration
			for sample := range 8 {
				started := time.Now()
				result := tx.Conn().PgConn().ExecParams(f.ctx, query.sql, query.values, query.oids, query.formats, nil).Read()
				duration := time.Since(started)
				wantRows := 1
				if partition.want == "" {
					wantRows = 0
				}
				if result.Err != nil || len(result.Rows) != wantRows || wantRows == 1 && (len(result.Rows[0]) != 1 || string(result.Rows[0][0]) != partition.want) {
					t.Fatal("exact scoped native policy result differs", len(result.Rows), result.Err)
				}
				if sample > 0 {
					elapsed = append(elapsed, duration)
				}
			}
			sort.Slice(elapsed, func(i, j int) bool { return elapsed[i] < elapsed[j] })
			t.Logf("seven warmed exact calls median=%s max=%s; SQL=%s Go-bindings=[string string] native-OIDs=%v native-formats=%v", elapsed[3], elapsed[6], query.sql, query.oids, query.formats)
			for range 3 {
				result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.values, query.oids, query.formats, nil).Read()
				if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("measure exact native policy-lock plan", result.Err)
				}
				var plans []struct {
					Plan          nativeOAuth2CallbackPlan `json:"Plan"`
					ExecutionTime float64                  `json:"Execution Time"`
				}
				err := json.Unmarshal(result.Rows[0][0], &plans)
				clear(result.Rows[0][0])
				wantRows := float64(1)
				if partition.want == "" {
					wantRows = 0
				}
				if err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != wantRows {
					t.Fatal("decode exact policy partition plan", err)
				}
				indexed := false
				var inspect func(nativeOAuth2CallbackPlan)
				inspect = func(node nativeOAuth2CallbackPlan) {
					if node.NodeType == "Seq Scan" || node.NodeType == "Sort" || node.ActualRows > 1 || node.ActualLoops > 1 || node.FilteredRows != 0 || node.SharedHit+node.SharedRead > 16 {
						t.Fatal("exact policy read examined growing work", node.NodeType, node.ActualRows, node.ActualLoops, node.SharedHit, node.SharedRead)
					}
					indexed = indexed || node.IndexName == "enforcement_policies_pkey"
					for _, child := range node.ChildPlans {
						inspect(child)
					}
				}
				inspect(plans[0].Plan)
				if !indexed {
					t.Fatal("exact policy read did not use the installed composite primary key")
				}
				t.Logf("execution-ms=%.3f structural-plan=%+v", plans[0].ExecutionTime, plans[0].Plan)
			}
		})
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal("rollback synthetic policy corpus and locks", err)
	}
}

func TestNativeBreakGlassIssuePolicyShareLockIsScopedAndReleased(t *testing.T) {
	f, _, _ := newProviderFixture(t)
	installProviderEnforcement(t, f)
	const organization = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) VALUES('org-test-basic',$1,37,'disabled'),('org-test-other',$1,73,'disabled')`, organization); err != nil {
		t.Fatal("install exact scoped storage-lock fixtures", err)
	}
	reader, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback(f.ctx) }()
	var version string
	if err := reader.QueryRow(f.ctx, ssopg.BreakGlassIssuePolicyQueryForTest, "org-test-basic", organization).Scan(&version); err != nil || version != "37" {
		t.Fatal("lock exact organization policy", err)
	}
	writer, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(f.ctx) }()
	if _, err := writer.Exec(f.ctx, `SELECT version FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE NOWAIT`, "org-test-other", organization); err != nil {
		t.Fatal("policy share lock escaped its tenant scope", err)
	}
	_, err = writer.Exec(f.ctx, `SELECT version FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE NOWAIT`, "org-test-basic", organization)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatal("policy read did not prevent a concurrent exact-row update", err)
	}
	if err := writer.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := reader.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	released, err := f.pool.Raw().BeginTx(f.ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = released.Rollback(f.ctx) }()
	if _, err := released.Exec(f.ctx, `SELECT version FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE NOWAIT`, "org-test-basic", organization); err != nil {
		t.Fatal("policy share lock survived transaction completion", err)
	}
}
