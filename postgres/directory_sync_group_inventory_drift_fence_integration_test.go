//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func directoryGroupInventoryTracedInspector(t *testing.T, x directoryGroupApplyFixture, config ssopg.DirectorySyncGroupEdgesConfig, tracer pgx.QueryTracer) *ssopg.DirectoryGroupSyncService {
	t.Helper()
	f := x.provider.f
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database, c.ConnConfig.Tracer = f.database, tracer
		return nil
	}})
	if err != nil {
		t.Fatal("connect the separate positive inventory observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close the positive inventory observation pool", err)
		}
	})
	return directoryGroupInventoryInspector(t, x, pool, config)
}

func TestNativeDirectoryGroupInventoryDriftRejectsSourceLocalAndActorChanges(t *testing.T) {
	for _, mutation := range []string{"source edge", "local member epoch", "actor epoch"} {
		t.Run(mutation, func(t *testing.T) {
			multi := newDirectoryMultiEdgeFixture(t)
			x, f := multi.fixture, multi.fixture.provider.f
			directoryGroupInventoryActiveUser(t, x)
			group, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: multi.secondGroupID})
			if err != nil {
				t.Fatal(err)
			}
			before := captureDirectoryBatchDriftState(t, multi)
			var afterMutation directoryBatchDriftState
			reads, changed, wrongTarget := 0, false, false
			var changeErr error
			tracer := directoryBatchDriftProjectionTrace{read: func(ctx context.Context, query pgx.TraceQueryStartData) {
				reads++
				if len(query.Args) != 7 || query.Args[0] != string(x.scope.TenantID) || query.Args[1] != string(x.scope.OrganizationID) ||
					query.Args[2] != x.scope.ProviderID || query.Args[3] != x.scope.ConnectionID || query.Args[5] != directoryTestTeam || query.Args[6] != x.userID ||
					query.Args[4] != x.groupID && query.Args[4] != multi.secondGroupID {
					wrongTarget = true
					return
				}
				if changed || mutation == "local member epoch" && reads != 3 || mutation != "local member epoch" && reads != 1 {
					return
				}
				switch mutation {
				case "source edge":
					response, err := x.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: multi.secondGroupID, IfMatch: group.ETag,
						IdempotencyKey: "positive-inventory-source-fence", ContentType: "application/scim+json",
						Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Changed source","members":[]}`)})
					changeErr, changed = err, err == nil && response.Status == 200 && response.ETag != group.ETag
				case "local member epoch":
					result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active'`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.userID)
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				case "actor epoch":
					result, err := f.pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1
 WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id=$3`, string(x.scope.TenantID), directoryTestAuthority, directoryTestActor)
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				}
				afterMutation = captureDirectoryBatchDriftState(t, multi)
			}}
			config := multi.config
			config.ApplyAuthorization = directoryGroupInventoryPolicy(x)
			inspector := directoryGroupInventoryTracedInspector(t, x, config, tracer)
			report, err := inspector.ObserveInventoryDrift(f.ctx, directoryGroupInventoryRequest(multi.generation))
			if wrongTarget || !changed || changeErr != nil {
				t.Fatal("the exact current owner did not change during positive inventory sampling", reads, changeErr)
			}
			if err == nil || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
				t.Fatal("changed source, attribution or actor authority disclosed a report or prefix", err)
			}
			if mutation != "actor epoch" && !errors.Is(err, sso.ErrDirectoryReconciliation) {
				t.Fatal("changed source/local observations did not retain the reconciliation failure", err)
			}
			if mutation == "actor epoch" && !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("withdrawn original actor authority did not deny inspection", err)
			}
			if afterMutation.original.generation != before.original.generation {
				t.Fatal("the fixture owner change unexpectedly advanced the generation")
			}
			assertDirectoryBatchDriftUnchanged(t, multi, afterMutation)
		})
	}
}

func TestNativeDirectoryGroupInventoryDriftOverCandidateBudgetRechecksProvider(t *testing.T) {
	multi := newDirectoryMultiEdgeFixture(t)
	x, f := multi.fixture, multi.fixture.provider.f
	directoryGroupInventoryActiveUser(t, x)
	reads, changed := 0, false
	var changeErr error
	var afterMutation directoryBatchDriftState
	tracer := directoryDriftProviderFenceTrace{read: func(ctx context.Context, _ pgx.TraceQueryStartData) {
		reads++
		if reads != 2 {
			return
		}
		result, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID)
		changeErr, changed = err, err == nil && result.RowsAffected() == 1
		afterMutation = captureDirectoryBatchDriftState(t, multi)
	}}
	config := multi.config
	config.ApplyAuthorization = directoryGroupInventoryPolicy(x)
	inspector := directoryGroupInventoryTracedInspector(t, x, config, tracer)
	request := directoryGroupInventoryRequest(multi.generation)
	request.MaximumEdges = 1
	report, err := inspector.ObserveInventoryDrift(f.ctx, request)
	if reads != 2 || !changed || changeErr != nil {
		t.Fatal("candidate-budget excess skipped its fresh final provider check", reads, changeErr)
	}
	if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
		t.Fatal("a withdrawn provider disclosed even an over-budget positive preview", err)
	}
	assertDirectoryBatchDriftUnchanged(t, multi, afterMutation)
}

func TestNativeDirectoryGroupInventoryDriftRetainsOriginalPolicyDeadline(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	generation := x.start(t)
	authorize := directoryGroupInventoryPolicy(x)
	var deadline time.Time
	decisions := 0
	config := x.workerConfig(t)
	config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decisions++
		evidence, err := authorize(ctx, d, epoch)
		deadline = d.Request.Environment.Time.Add(500 * time.Millisecond)
		evidence.ValidUntil = deadline
		return evidence, err
	})
	reads := 0
	tracer := directoryBatchDriftProjectionTrace{read: func(ctx context.Context, _ pgx.TraceQueryStartData) {
		reads++
		select {
		case <-time.After(time.Until(deadline) + 10*time.Millisecond):
		case <-ctx.Done():
		}
	}}
	inspector := directoryGroupInventoryTracedInspector(t, x, config, tracer)
	before := captureDirectoryDriftState(t, x, generation.ID)
	report, err := inspector.ObserveInventoryDrift(f.ctx, directoryGroupInventoryRequest(generation))
	if decisions != 1 || reads != 1 || time.Now().Before(deadline) || err == nil || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
		t.Fatal("positive inventory renewed its original policy or outlived its deadline", decisions, reads, err)
	}
	assertDirectoryDriftUnchanged(t, x, generation.ID, before)
}
