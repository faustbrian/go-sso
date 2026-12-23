//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TestNativeEnforcementPolicyDomainsQueryScale measures the recorded-domain
// insert and the locked read against a dense table, proving both stay a
// bounded primary-key probe and that the read returns exactly one revision.
func TestNativeEnforcementPolicyDomainsQueryScale(t *testing.T) {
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
			t.Error("rollback domain query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderEnforcementMigrationSource{Version: 395},
		RequiredEnforcementMigrationSource{Version: 396}, EnforcementPolicyDomainsMigrationSource{Version: 397},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load enforcement domain schema", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install enforcement domain schema", err)
			}
		}
	}
	const tenant = "domain-cost-hot"
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode)
 SELECT $1,'domain-cost-org-'||n,7,'disabled' FROM generate_series(1,20000) n`, tenant); err != nil || tag.RowsAffected() != 20000 {
		t.Fatal("seed policies", err)
	}
	// Every organization has three historical revisions with 1..3 domains,
	// and the hot organization has 128 domains on its current revision.
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.enforcement_policy_domains(tenant_id,organization_id,policy_version,domain)
 SELECT $1,'domain-cost-org-'||n,v,'d'||d||'.org'||n||'.example' FROM generate_series(1,20000) n, generate_series(4,6) v, generate_series(1,1+n%3) d`, tenant); err != nil || tag.RowsAffected() == 0 {
		t.Fatal("seed historical domains", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sso_providers.enforcement_policy_domains(tenant_id,organization_id,policy_version,domain)
 SELECT $1,'domain-cost-org-1',8,'d'||d||'.hot.example' FROM generate_series(1,128) d`, tenant); err != nil {
		t.Fatal("seed widest revision", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE sso_providers.enforcement_policy_domains; SET LOCAL statement_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		sql  string
		args []any
		rows int
	}{
		{"read-widest", readEnforcementPolicyDomainsSQL, []any{tenant, "domain-cost-org-1", "8"}, 128},
		{"read-one", readEnforcementPolicyDomainsSQL, []any{tenant, "domain-cost-org-3", "6"}, 1},
		{"read-absent-revision", readEnforcementPolicyDomainsSQL, []any{tenant, "domain-cost-org-3", "9"}, 0},
		{"read-foreign-tenant", readEnforcementPolicyDomainsSQL, []any{"domain-cost-other", "domain-cost-org-3", "6"}, 0},
		{"insert", insertEnforcementPolicyDomainSQL, []any{tenant, "domain-cost-org-2", "8", "new.example"}, 1},
	} {
		var plans []struct {
			Plan json.RawMessage `json:"Plan"`
		}
		var wire []byte
		// EXPLAIN ANALYZE executes the insert, so sample inside a savepoint.
		if _, err := tx.Exec(ctx, "SAVEPOINT domain_explain"); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+c.sql, c.args...).Scan(&wire); err != nil {
			t.Fatal("explain", c.name, err)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT domain_explain; RELEASE SAVEPOINT domain_explain"); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("decode plan", c.name, err)
		}
		plan := string(plans[0].Plan)
		if strings.Contains(plan, `"Seq Scan"`) || strings.Contains(plan, "Temp Read") && !strings.Contains(plan, `"Temp Read Blocks": 0`) {
			t.Fatal("domain statement lost its bounded index access", c.name, plan)
		}
		if strings.HasPrefix(c.name, "read") && !strings.Contains(plan, "enforcement_policy_domains_pkey") {
			t.Fatal("domain read did not probe the primary key", c.name, plan)
		}
		if _, err := tx.Exec(ctx, "SAVEPOINT domain_sample"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if c.name == "insert" {
			tag, err := tx.Exec(ctx, c.sql, c.args...)
			if err != nil || int(tag.RowsAffected()) != c.rows {
				t.Fatal("insert", err)
			}
		} else {
			rows, err := tx.Query(ctx, c.sql, c.args...)
			if err != nil {
				t.Fatal(c.name, err)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(got) != c.rows {
				t.Fatal("domain read returned wrong revision", c.name, len(got), err)
			}
		}
		t.Logf("query=%s took=%s plan=%s", c.name, time.Since(started), plan)
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT domain_sample; RELEASE SAVEPOINT domain_sample"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT bad_domain"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, insertEnforcementPolicyDomainSQL, tenant, "domain-cost-org-2", "8", "Upper.Example"); err == nil {
		t.Fatal("noncanonical domain stored")
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT bad_domain"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, insertEnforcementPolicyDomainSQL, tenant, "domain-cost-absent-org", "8", "orphan.example"); err == nil {
		t.Fatal("domain stored for an organization without a policy")
	}
}
