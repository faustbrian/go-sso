//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestNativeDirectorySyncMixedCustodyQueryScale(t *testing.T) {
	for _, resume := range []bool{false, true} {
		name := "admit-original"
		if resume {
			name = "resume-original"
		}
		t.Run(name, func(t *testing.T) {
			j := newDirectoryMixedJourney(t)
			installRetainedMixedCustody(t, j)
			x, f := j.fixture, j.fixture.provider.f
			const history = 20000
			populateDirectoryGroupQueryHistory(t, x, history)
			request := j.request
			request.Deltas = request.Deltas[:2]
			var commitment, original []byte
			if resume {
				loss, fault := providerLossService(t, f, x.provider.config, "INSERT INTO organization.directory_membership_grants")
				loss, err := loss.ForOrganization(string(x.scope.OrganizationID))
				if err != nil {
					t.Fatal(err)
				}
				admin, err := loss.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
				if err != nil {
					t.Fatal(err)
				}
				worker, err := admin.WithRetainedMixedChildren(j.config)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := worker.ApplyGeneration(f.ctx, request); !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) {
					t.Fatal("prepare genuine retained pending original", err)
				}
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&commitment, &original); err != nil {
					t.Fatal(err)
				}
				defer clear(original)
			}
			trace := new(providerTrace)
			provider, err := tracedProviderService(t, f, x.provider.config, trace).ForOrganization(string(x.scope.OrganizationID))
			if err != nil {
				t.Fatal(err)
			}
			admin, err := provider.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			worker, err := admin.WithRetainedMixedChildren(j.config)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			var result sso.DirectoryApplyResult
			if resume {
				result, err = worker.ResumeGeneration(f.ctx, j.generation.ID)
			} else {
				result, err = worker.ApplyGeneration(f.ctx, request)
			}
			elapsed := time.Since(started)
			if err != nil || len(result.ChildOutcomes) != 2 || result.Checkpoint == ([32]byte{}) {
				t.Fatal("actual retained native operation at scale", err)
			}
			assertRetainedMixedOriginalEffects(t, j, 2)
			trace.mu.Lock()
			queries, traceErr := append([]providerQuery(nil), trace.queries...), trace.err
			trace.mu.Unlock()
			if traceErr != nil {
				t.Fatal(traceErr)
			}
			var captured providerQuery
			for _, query := range queries {
				matches := strings.Contains(query.sql, "pending_original=$11")
				if resume {
					matches = strings.HasPrefix(query.sql, "SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations")
				}
				if matches && (captured.sql == "" || len(query.oids) > len(captured.oids)) {
					captured = query
				}
			}
			if captured.sql == "" {
				t.Fatal("trace missed the exact new custody query")
			}
			if !resume {
				if len(captured.args) != 11 {
					t.Fatal("retained hold lost original argument shapes")
				}
				commitment = captured.args[9].([]byte)
				original = captured.args[10].([]byte)
			}
			var server, column, indexes string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid='sso_providers.directory_sync_generations'::regclass AND attname='pending_original'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='sso_providers' AND tablename='directory_sync_generations')`).Scan(&server, &column, &indexes); err != nil || column != "bytea" {
				t.Fatal("actual retained custody schema", err)
			}
			types := make([]string, len(captured.args))
			for i, arg := range captured.args {
				types[i] = fmt.Sprintf("%T", arg)
			}
			t.Logf("PostgreSQL=%s pending_original=%s history=%d (17999 same source); indexes=%s; actual %s=%s SQL-calls=%d binding-types=%v", server, column, history, indexes, name, elapsed, len(queries), types)
			for _, partition := range []string{"exact hit", "foreign connection", "stale predecessor", "closed generation"} {
				for range 3 {
					measureRetainedMixedQuery(t, j, captured, resume, partition, commitment, original)
				}
			}
			assertRetainedMixedOriginalEffects(t, j, 2)
		})
	}
}

func measureRetainedMixedQuery(t *testing.T, j directoryMixedJourney, query providerQuery, resume bool, partition string, commitment, original []byte) {
	t.Helper()
	f := j.fixture.provider.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(f.ctx); err != nil {
			t.Error(err)
		}
	}()
	state := "running"
	var pending, retained []byte
	if resume {
		state, pending, retained = "reconciling", commitment, original
	}
	if partition == "closed generation" {
		state, pending, retained = "canceled", nil, nil
	}
	predecessor := j.generation.Checkpoint
	if partition == "stale predecessor" {
		predecessor = [32]byte{0x95}
	}
	if _, err := tx.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state=$2,pending_batch=$3,pending_original=$4,checkpoint=$5,version=1,
 connection_id=CASE WHEN $6 THEN connection_id||'-foreign' ELSE connection_id END WHERE generation_id=$1`,
		string(j.generation.ID), state, pending, retained, predecessor[:], partition == "foreign connection"); err != nil {
		t.Fatal("rollback-only original-row state for exact-query cost", err)
	}
	bound := nativeProviderGrantRevocationWireBindings(t, f, tx, query)
	if _, err := tx.Exec(f.ctx, "SAVEPOINT custody_plan"); err != nil {
		t.Fatal(err)
	}
	explainDirectoryCursorPlan(t, f, tx, bound, "retained mixed "+partition)
	if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT custody_plan"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	result := tx.Conn().PgConn().ExecParams(f.ctx, bound.sql, bound.values, bound.oids, bound.formats, nil).Read()
	elapsed := time.Since(started)
	rows := result.CommandTag.RowsAffected()
	if resume {
		rows = int64(len(result.Rows))
	}
	want := int64(0)
	if partition == "exact hit" {
		want = 1
	}
	if result.Err != nil || rows != want {
		t.Fatal("exact native custody query returned wrong bounded result", partition, rows, want, result.Err)
	}
	t.Logf("retained mixed %s native query=%s rows=%d; warm client statement time; setup/EXPLAIN/rollback/commit excluded; no concurrent load, not production p99", partition, elapsed, rows)
}
