//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

// The native callback, including its original arg builders, supplies both SQL
// statements and bindings. Copied encrypted rows supply cardinality only.
func TestNativeSAMLCallbackMaterialAndDispositionRepresentativePlans(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f := x.start.start.enable.f
	var pending []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT binding_envelope FROM sso_providers.login_transactions WHERE start_command_id=$1`, x.started.TransactionID).Scan(&pending); err != nil {
		t.Fatal("retain pending callback ciphertext in memory only", err)
	}
	defer clear(pending)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(ctx); err != nil && err != pgx.ErrTxClosed {
			t.Error("rollback callback plan population", err)
		}
	})
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	populateNativeSAMLCallbackScale(t, f, tx, x)
	trace := new(providerTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database, c.ConnConfig.Tracer = f.database, trace
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &providerWireConn{Conn: conn, trace: trace}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("connect same-primary native callback trace pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close callback trace pool", err)
		}
	})
	got, err := ssopg.ProviderSAMLCallbackWithPoolForTest(x.completion, pool).SigninCallback(f.ctx, x.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.calls != 1 {
		t.Fatal("capture successful original native SAML callback", err)
	}
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.queries = nil
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	selected := map[string]providerQuery{}
	for _, query := range queries {
		switch {
		case strings.HasPrefix(query.sql, "WITH exact_login AS MATERIALIZED") && strings.Contains(query.sql, "SELECT i.* FROM installed i CROSS JOIN exact_login"):
			if len(query.oids) == 0 {
				selected["material"] = query
			}
		case query.sql == ssopg.ProviderSAMLCallbackDispositionSQLForTest && len(query.oids) != 0:
			selected["disposition"] = query
		}
	}
	if len(selected) != 2 || len(selected["disposition"].oids) != 7 {
		t.Fatal("missing actual material arg pack or exact native disposition wire bindings")
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.login_transactions SET completed_at=NULL,binding_envelope=$2 WHERE start_command_id=$1`, x.started.TransactionID, pending); err != nil {
		t.Fatal("restore pending original only inside rollback fixture", err)
	}
	if _, err := tx.Exec(f.ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.credentials; ANALYZE sso_providers.login_transactions; SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var columns, indexes []byte
	var providers, credentials, retained, active, hot int
	if err := tx.QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT count(*) FROM sso_providers.providers),(SELECT count(*) FROM sso_providers.credentials),
 (SELECT count(*) FROM sso_providers.login_transactions WHERE completed_at IS NOT NULL),
 (SELECT count(*) FROM sso_providers.login_transactions WHERE completed_at IS NULL),
 (SELECT count(*) FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','credentials','login_transactions') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,pg_get_indexdef(i.indexrelid)) ORDER BY c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relname IN ('providers','credentials','login_transactions') AND i.indisvalid AND i.indisready)`, selected["material"].args[:2]...).Scan(&engine, &providers, &credentials, &retained, &active, &hot, &columns, &indexes); err != nil {
		t.Fatal("inspect actual engine, schema, usable indexes and tenant skew", err)
	}
	if providers != 10001 || credentials != 10001 || retained != 10000 || active != 1025 || hot != 1001 {
		t.Fatal("representative native callback population mismatch", providers, credentials, retained, active, hot)
	}
	t.Logf("PostgreSQL=%s providers=%d credentials=%d retained-logins=%d active-logins=%d hot-tenant-provider-scopes=%d columns=%s usable-indexes=%s; normal planner, fresh statistics, isolated serial warm cache", engine, providers, credentials, retained, active, hot, columns, indexes)
	for _, name := range []string{"material", "disposition"} {
		query := selected[name]
		types := make([]string, len(query.args))
		for i, arg := range query.args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		oids := query.oids
		if len(oids) == 0 {
			description, err := tx.Conn().Prepare(f.ctx, "", query.sql)
			if err != nil {
				t.Fatal("inspect real pgx inferred material parameter types", err)
			}
			oids = description.ParamOIDs
		}
		t.Logf("query=%s exact-SQL=%s actual-Go-binding-types=%v actual-parameter-OIDs=%v captured-wire-formats=%v; binding values redacted", name, query.sql, types, oids, query.formats)
	}
	for _, partition := range []string{"enabled-original", "disabled-immediate-successor-fence-only", "missing-provider", "unrelated-provider", "missing-login"} {
		if _, err := tx.Exec(f.ctx, "SAVEPOINT callback_material_partition"); err != nil {
			t.Fatal(err)
		}
		if partition == "disabled-immediate-successor-fence-only" {
			if tag, err := tx.Exec(f.ctx, `UPDATE sso_providers.providers SET enabled=false,metadata_version=metadata_version+1,enablement_proof=NULL,enablement_credential_generation=NULL WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, selected["material"].args[:3]...); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("stage exact disabled successor state without forging a drain receipt", err)
			}
		}
		for _, name := range []string{"material", "disposition"} {
			if name == "disposition" && partition == "missing-login" {
				continue // The provider-only fence has no login selector.
			}
			query := selected[name]
			changes := map[int]any{}
			switch partition {
			case "missing-provider":
				changes[2] = "absent-saml-callback-plan-provider"
			case "unrelated-provider":
				changes[2] = "saml-callback-cost-1"
			case "missing-login":
				digest := sha256.Sum256([]byte("absent-original-saml-callback-plan-state"))
				changes[9] = digest[:]
			}
			query = nativeProviderLogoutQueryBindings(t, query, changes)
			want := 0
			if partition == "enabled-original" || partition == "disabled-immediate-successor-fence-only" {
				want = 1
			}
			measureSAMLCallbackMaterialPlan(t, f, tx, name, partition, query, want, partition == "enabled-original")
		}
		if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT callback_material_partition; RELEASE SAVEPOINT callback_material_partition"); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("two changed native SELECTs only; one explicit warmup then three complete Query/transfer/decode samples per partition; original deadlines are never renewed. Disabled state measures fence eligibility only, not authenticated drain/revoke receipt or metadata decryption. No predecessor comparison, cold I/O, pool wait, contention, protocol-verifier performance, full callback cost or production-latency claim")
}

func measureSAMLCallbackMaterialPlan(t *testing.T, f *orgFixture, tx pgx.Tx, name, partition string, query providerQuery, wantRows int, wantEnabled bool) {
	t.Helper()
	if got := explainDirectoryCursorPlan(t, f, tx, query, "saml-callback-"+name+"/"+partition); got != float64(wantRows) {
		t.Fatal("existing exact-binding EXPLAIN helper returned unexpected cardinality", name, partition, got, wantRows)
	}
	var wire []byte
	if len(query.oids) == 0 {
		if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.args...).Scan(&wire); err != nil {
			t.Fatal("explain exact native pgx material args", err)
		}
	} else {
		result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.values, query.oids, query.formats, nil).Read()
		if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
			t.Fatal("explain exact disposition wire bindings", result.Err)
		}
		wire = result.Rows[0][0]
	}
	var plans []struct {
		Plan      nativeOAuth2CallbackPlan `json:"Plan"`
		Planning  float64                  `json:"Planning Time"`
		Execution float64                  `json:"Execution Time"`
	}
	err := json.Unmarshal(wire, &plans)
	clear(wire)
	if err != nil || len(plans) != 1 {
		t.Fatal("decode redacted structural SAML callback plan", err)
	}
	indexes := map[string]bool{}
	var inspect func(nativeOAuth2CallbackPlan)
	inspect = func(node nativeOAuth2CallbackPlan) {
		work := (node.ActualRows + node.FilteredRows) * float64(node.ActualLoops)
		if work > 1 || node.JoinFiltered*float64(node.ActualLoops) > 1 || node.NodeType == "Seq Scan" || node.NodeType == "Sort" {
			t.Fatal("callback query exceeded bounded point-lookup work", name, partition, node.NodeType, node.RelationName, node.IndexName, work)
		}
		indexes[node.IndexName] = true
		for _, child := range node.ChildPlans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if wantRows == 1 {
		providerIndex := indexes["providers_pkey"] || indexes["providers_tenant_id_organization_id_issuer_digest_key"]
		if !providerIndex || !indexes["credentials_pkey"] || name == "material" && !indexes["login_transactions_pkey"] {
			t.Fatal("matching callback query lost its exact native indexes", name, partition, indexes)
		}
	}
	var samples [3]time.Duration
	for sample := -1; sample < len(samples); sample++ {
		start := time.Now()
		count := 0
		if len(query.oids) == 0 {
			rows, err := tx.Query(f.ctx, query.sql, query.args...)
			if err != nil {
				t.Fatal("execute native material bindings", err)
			}
			for rows.Next() {
				values, err := rows.Values()
				if err != nil || len(values) != 9 || values[4] != wantEnabled {
					rows.Close()
					t.Fatal("native material result changed", partition, err)
				}
				for _, value := range values {
					if encrypted, ok := value.([]byte); ok {
						clear(encrypted)
					}
				}
				count++
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			rows.Close()
		} else {
			result := tx.Conn().PgConn().ExecParams(f.ctx, query.sql, query.values, query.oids, query.formats, nil).Read()
			if result.Err != nil {
				t.Fatal("execute native disposition bindings", result.Err)
			}
			for _, row := range result.Rows {
				want := "f"
				if wantEnabled {
					want = "t"
				}
				if len(row) != 1 || string(row[0]) != want {
					t.Fatal("native disposition enabled result changed", partition)
				}
				clear(row[0])
				count++
			}
		}
		elapsed := time.Since(start)
		if count != wantRows {
			t.Fatal("native callback result cardinality changed", name, partition, count, wantRows)
		}
		if sample >= 0 {
			samples[sample] = elapsed
		}
	}
	safePlan, err := json.Marshal(plans)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("query=%s partition=%s rows=%d enabled=%t three-complete-warm-samples=%v safe-plan=%s", name, partition, wantRows, wantEnabled, samples, safePlan)
}
