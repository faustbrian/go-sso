//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestNativeOAuth2ProviderUpdateQueryScale(t *testing.T) {
	f, service, config := newProviderFixtureWithUpdates(t, false)
	installProviderProtocolHistory(t, f)
	service, _ = service.WithOAuthRegistration()
	registration := providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	created, err := service.ProviderRegisterOauth(f.ctx, registration)
	if err != nil {
		t.Fatal(err)
	}
	populateProviderQueryRows(t, f, created.Provider.ID)
	trace := new(providerTrace)
	service = tracedProviderService(t, f, config, trace)
	service, _ = service.WithOAuthRegistration()
	service, _ = service.ForOrganization(registration.OrganizationID)
	var elapsed []time.Duration
	for version := uint64(1); version <= 7; version++ {
		request := oauthProviderUpdateRequest(t, registration, created.Provider.ID, version, version+2, fmt.Sprintf("oauth-update-scale-%d", version))
		started := time.Now()
		out, err := service.ProviderUpdate(f.ctx, request)
		elapsed = append(elapsed, time.Since(started))
		if err != nil || out.Provider.Version != version+1 || out.Provider.MappingVersion != version+2 {
			t.Fatal("scaled native OAuth successor", err)
		}
	}
	for _, provider := range []string{"missing", "scale-00000001"} {
		request := oauthProviderUpdateRequest(t, registration, provider, 1, 3, "oauth-update-scale-no-match-"+provider)
		if _, err := service.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("scaled missing or cross-protocol provider disclosed", err)
		}
	}
	sort.Slice(elapsed, func(i, j int) bool { return elapsed[i] < elapsed[j] })
	var rows, hot int
	var server string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='org-test-basic'),current_setting('server_version') FROM sso_providers.providers`).Scan(&rows, &hot, &server); err != nil || rows != 100001 || hot != 10001 {
		t.Fatal("scale distribution changed", err)
	}
	t.Logf("isolated PostgreSQL %s; providers=%d hot organization=%d; seven native OAuth metadata updates median=%s max=%s including current authority/key/counter/envelope/commit; warm fixture, no concurrent load", server, rows, hot, elapsed[3], elapsed[6])
	trace.mu.Lock()
	queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
	trace.mu.Unlock()
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	seen := make(map[string]bool)
	for _, query := range queries {
		if !strings.Contains(query.sql, "AND protocol='oauth2'") {
			continue
		}
		partition := query.sql
		if strings.HasPrefix(query.sql, "SELECT") && len(query.args) > 2 && query.args[2] != created.Provider.ID {
			partition += "/" + fmt.Sprint(query.args[2])
		}
		if seen[partition] {
			continue
		}
		seen[partition] = true
		types := make([]string, len(query.args))
		for i, arg := range query.args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		for _, candidate := range []bool{false, true} {
			for range 3 {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				sql := query.sql
				if !candidate {
					sql = strings.TrimSuffix(sql, " AND protocol='oauth2'")
				}
				if strings.HasPrefix(sql, "UPDATE") {
					_, err = tx.Exec(f.ctx, `UPDATE sso_providers.providers SET metadata_version=1,metadata_configuration_envelope=NULL,metadata_mapping_version=NULL WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, query.args[0], query.args[1], query.args[2])
				}
				var plan []byte
				if err == nil {
					if len(query.oids) > 0 {
						result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql, query.values, query.oids, query.formats, nil).Read()
						err = result.Err
						if err == nil && len(result.Rows) == 1 && len(result.Rows[0]) == 1 {
							plan = result.Rows[0][0]
						}
					} else {
						err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql, query.args...).Scan(&plan)
					}
				}
				rollbackErr := tx.Rollback(f.ctx)
				if err != nil || rollbackErr != nil || len(plan) == 0 {
					t.Fatal("actual OAuth query/binding plan", err, rollbackErr)
				}
				t.Logf("candidate=%t actual SQL=%s binding types=%v native-OIDs=%v native-formats=%v plan=%s", candidate, sql, types, query.oids, query.formats, string(plan))
			}
		}
	}
	if len(seen) != 4 {
		t.Fatal("missing matched, absent, cross-protocol or successor-write plan", len(seen))
	}
}
