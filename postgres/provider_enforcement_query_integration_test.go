//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Synthetic rows measure detached metadata reads only. They do not establish
// domain ownership, a usable provider configuration or login-policy authority.
func TestNativeProviderEnforcementQueryScale(t *testing.T) {
	f, legacy, config := newProviderFixture(t)
	installProviderEnforcement(t, f)
	selected := withProviderEnforcement(t, legacy)
	request := providerRequest(t, "https://enforcement-query.example.com", "enforcement-query-seed")
	seed, err := selected.ProviderRegisterOidc(f.ctx, request)
	if err != nil || seed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("register genuine selected provider seed", err)
	}
	populateProviderQueryRows(t, f, seed.Provider.ID)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) SELECT DISTINCT tenant_id,organization_id,1,'disabled' FROM sso_providers.providers ON CONFLICT(tenant_id,organization_id) DO NOTHING; ANALYZE sso_providers.enforcement_policies`); err != nil {
		t.Fatal("populate isolated policy cardinality for metadata cost comparison", err)
	}
	var providers, hot, policies int
	var version string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='org-test-basic'),(SELECT count(*) FROM sso_providers.enforcement_policies),current_setting('server_version') FROM sso_providers.providers`).Scan(&providers, &hot, &policies, &version); err != nil || providers != 100001 || hot != 10001 || policies != 1001 {
		t.Fatal("enforcement query corpus cardinality differs", providers, hot, policies, err)
	}
	var policyKeyType, policyVersionType, policyIndex string
	var policyIndexUsable bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid='sso_providers.enforcement_policies'::regclass AND attname='tenant_id'),(SELECT format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid='sso_providers.enforcement_policies'::regclass AND attname='version'),pg_get_indexdef(indexrelid),indisvalid AND indisready FROM pg_index WHERE indexrelid='sso_providers.enforcement_policies_pkey'::regclass`).Scan(&policyKeyType, &policyVersionType, &policyIndex, &policyIndexUsable); err != nil || policyKeyType != "text" || policyVersionType != "numeric(20,0)" || !policyIndexUsable {
		t.Fatal("actual policy storage does not match native scoped binding/access contract", err)
	}
	t.Logf("isolated PostgreSQL %s; providers=%d hot organization=%d enforcement policies=%d; native C-collated scoped primary keys; no concurrent load; warmed pool/client/session/organization overhead included", version, providers, hot, policies)
	t.Logf("actual policy key type=%s revision type=%s usable index=%s", policyKeyType, policyVersionType, policyIndex)
	trace := new(providerTrace)
	legacy = tracedProviderService(t, f, config, trace)
	selected = withProviderEnforcement(t, legacy)
	operations := []struct {
		name   string
		get    bool
		cursor sso.ProviderID
		limit  uint32
	}{
		{name: "exact-get", get: true},
		{name: "missing-get", get: true, cursor: "missing"},
		{name: "dense-first", limit: 100},
		{name: "dense-deep", cursor: "scale-00009000", limit: 100},
		{name: "sparse-tail", cursor: "scale-00009999", limit: 100},
		{name: "empty-tail", cursor: "zzzz", limit: 1},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			var timings [2][]time.Duration
			var plans [2]providerQuery
			for sample := range 7 {
				var outputs [2]sso.ProviderListResult
				var failures [2]error
				for step := range 2 {
					mode := (sample + step) % 2
					service := []*ssopg.ProviderService{legacy, selected}[mode]
					trace.mu.Lock()
					trace.queries = nil
					trace.err = nil
					trace.mu.Unlock()
					started := time.Now()
					if operation.get {
						id := sso.ProviderID(seed.Provider.ID)
						if operation.cursor != "" {
							id = operation.cursor
						}
						got, err := service.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: request.OrganizationID, ProviderID: id})
						failures[mode] = err
						if err == nil {
							outputs[mode].Providers = []sso.Provider{got.Provider}
						}
					} else {
						outputs[mode], failures[mode] = service.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: request.OrganizationID, Cursor: operation.cursor, Limit: operation.limit})
					}
					timings[mode] = append(timings[mode], time.Since(started))
					trace.mu.Lock()
					queries := append([]providerQuery(nil), trace.queries...)
					traceErr := trace.err
					trace.mu.Unlock()
					if traceErr != nil || len(queries) != 1 || !strings.Contains(queries[0].sql, "sso_providers.providers") {
						t.Fatal("metadata operation added a separate policy round trip", mode, len(queries), traceErr)
					}
					joined := strings.Contains(queries[0].sql, "sso_providers.enforcement_policies")
					if joined != (mode == 1) {
						t.Fatal("selected policy metadata was not part of the exact provider statement", mode)
					}
					plans[mode] = queries[0]
					for i := range outputs[mode].Providers {
						if outputs[mode].Providers[i].EnforcementVersion != uint64(mode) {
							t.Fatal("native scoped policy projection changed", mode)
						}
						outputs[mode].Providers[i].EnforcementVersion = 0
					}
				}
				wantError := error(nil)
				if operation.name == "missing-get" {
					wantError = sso.ErrForbidden
				}
				if !errors.Is(failures[0], wantError) || !errors.Is(failures[1], wantError) || !reflect.DeepEqual(outputs[0], outputs[1]) {
					t.Fatal("baseline and selected native operations are not equivalent apart from enforcement metadata", failures[0], failures[1])
				}
			}
			for mode, name := range []string{"legacy", "selected"} {
				sort.Slice(timings[mode], func(i, j int) bool { return timings[mode][i] < timings[mode][j] })
				t.Logf("%s %s: seven alternating warmed calls median=%s max=%s; exactly one provider SQL statement per call", name, operation.name, timings[mode][3], timings[mode][6])
				proveEnforcementQueryPlan(t, f, plans[mode], false)
			}
		})
	}

	const freshOrganization = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
	prepared, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: freshOrganization, Slug: "query-fresh", Name: "Query fresh", CorrelationID: "enforcement-query"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.service.Execute(f.ctx, prepared); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create genuine registration bootstrap owner", err)
	}
	fresh := providerRequest(t, "https://enforcement-query-fresh.example.com", "enforcement-query-fresh")
	fresh.OrganizationID = freshOrganization
	trace.mu.Lock()
	trace.queries = nil
	trace.err = nil
	trace.mu.Unlock()
	started := time.Now()
	registered, err := selected.ProviderRegisterOidc(f.ctx, fresh)
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected registration at representative cardinality", err)
	}
	t.Logf("native selected registration with absent-policy bootstrap at scale elapsed=%s", time.Since(started))
	trace.mu.Lock()
	queries := append([]providerQuery(nil), trace.queries...)
	traceErr := trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	var bootstraps []providerQuery
	for _, query := range queries {
		if strings.HasPrefix(query.sql, "INSERT INTO sso_providers.enforcement_policies") {
			bootstraps = append(bootstraps, query)
		}
	}
	if len(bootstraps) != 1 {
		t.Fatal("native registration did not capture exactly one transaction-owned policy bootstrap", len(bootstraps))
	}
	proveEnforcementQueryPlan(t, f, bootstraps[0], true)
	proveEnforcementQueryPlan(t, f, bootstraps[0], false)
}

func proveEnforcementQueryPlan(t *testing.T, f *orgFixture, query providerQuery, bootstrap bool) {
	t.Helper()
	types := make([]string, len(query.args))
	for i, arg := range query.args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	for range 3 {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if bootstrap {
			_, err = tx.Exec(f.ctx, `DELETE FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`, query.args[0], query.args[1])
		}
		var plan []byte
		if err == nil && len(query.oids) != 0 {
			result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.values, query.oids, query.formats, nil).Read()
			err = result.Err
			if err == nil {
				if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					err = fmt.Errorf("unexpected native policy plan result")
				} else {
					plan = result.Rows[0][0]
				}
			}
		} else if err == nil {
			err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.args...).Scan(&plan)
		}
		rollbackErr := tx.Rollback(f.ctx)
		if err != nil || rollbackErr != nil {
			t.Fatal("actual typed enforcement metadata plan", err, rollbackErr)
		}
		t.Logf("actual SQL=%s; absent-policy=%t binding types=%v native-OIDs=%v native-formats=%v; plan=%s", query.sql, bootstrap, types, query.oids, query.formats, string(plan))
	}
}
