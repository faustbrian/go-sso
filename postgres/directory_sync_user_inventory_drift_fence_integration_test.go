//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func directoryUserInventoryTracedInspector(t *testing.T, x directoryGroupApplyFixture, tracer pgx.QueryTracer, policy directoryUserPolicy) *ssopg.DirectoryUserSyncService {
	t.Helper()
	f := x.provider.f
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database, c.ConnConfig.Tracer = f.database, tracer
		return nil
	}})
	if err != nil {
		t.Fatal("connect the separate inventory observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close the inventory observation pool", err)
		}
	})
	return directoryUserInventoryInspector(t, x, pool, policy)
}

func TestNativeDirectoryUserInventoryDriftUnprovenSkipsAttribution(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687})
	f := x.provider.f
	generation := x.start(t)
	reads := 0
	tracer := directoryUserDriftAttributionTrace{read: func(context.Context, pgx.TraceQueryStartData) { reads++ }}
	inspector := directoryUserInventoryTracedInspector(t, x, tracer, directoryUserInventoryInspectionPolicy(x))
	before := captureDirectoryUserInventoryDriftState(t, x)
	report, err := inspector.ObserveInventoryDrift(f.ctx, directoryUserInventoryDriftRequest(generation))
	if err != nil || !report.Complete || len(report.Users) != 1 || reads != 0 {
		t.Fatal("unproven User activity read an organization attribution or lost its complete source observation", reads, err)
	}
	entry := report.Users[0]
	if entry.Source.ResourceID != x.userID || entry.Drift != (ssopg.DirectoryUserDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}) {
		t.Fatal("unproven activity disclosed independent local attribution or inferred a deletion")
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("unproven inventory inspection changed native state")
	}
}

func TestNativeDirectoryUserInventoryDriftRejectsSourceAndLocalChanges(t *testing.T) {
	for _, mutation := range []string{"source revision", "local authorization version"} {
		t.Run(mutation, func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687})
			f := x.provider.f
			user, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
			if err != nil {
				t.Fatal(err)
			}
			active, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: user.ETag,
				ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)})
			if err != nil {
				t.Fatal(err)
			}
			generation := x.start(t)
			before := captureDirectoryUserInventoryDriftState(t, x)
			reads, changed, wrongTarget := 0, false, false
			var changeErr error
			var afterMutation string
			tracer := directoryUserDriftAttributionTrace{read: func(ctx context.Context, query pgx.TraceQueryStartData) {
				reads++
				if !reflect.DeepEqual(query.Args, []any{string(x.scope.TenantID), string(x.scope.OrganizationID), x.userID, x.scope.ProviderID, x.scope.ConnectionID}) {
					wrongTarget = true
					return
				}
				if mutation == "source revision" && reads == 1 {
					response, err := x.native.Execute(ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: active.ETag,
						ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
					changeErr, changed = err, err == nil && response.ETag != active.ETag && response.Status == 200
				} else if mutation == "local authorization version" && reads == 2 {
					result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active'`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.userID)
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				}
				if changed {
					afterMutation = captureDirectoryUserInventoryDriftState(t, x)
				}
			}}
			inspector := directoryUserInventoryTracedInspector(t, x, tracer, directoryUserInventoryInspectionPolicy(x))
			report, err := inspector.ObserveInventoryDrift(f.ctx, directoryUserInventoryDriftRequest(generation))
			if wrongTarget || !changed || changeErr != nil || afterMutation == before {
				t.Fatal("the actual selected owner did not change during inventory sampling", reads, changeErr)
			}
			if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
				t.Fatal("changed native source or local state disclosed a complete or partial inventory report", err)
			}
			if captureDirectoryUserInventoryDriftState(t, x) != afterMutation {
				t.Fatal("rejected inventory inspection added effects beyond the fixture's owner change")
			}
		})
	}
}

func TestNativeDirectoryUserInventoryDriftOverBudgetRechecksProvider(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687})
	f := x.provider.f
	generation := x.start(t)
	reads, changed := 0, false
	var changeErr error
	var afterMutation string
	tracer := directoryDriftProviderFenceTrace{read: func(ctx context.Context, query pgx.TraceQueryStartData) {
		reads++
		if reads != 2 {
			return
		}
		result, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID)
		changeErr, changed = err, err == nil && result.RowsAffected() == 1
		afterMutation = captureDirectoryUserInventoryDriftState(t, x)
	}}
	inspector := directoryUserInventoryTracedInspector(t, x, tracer, directoryUserInventoryInspectionPolicy(x))
	request := directoryUserInventoryDriftRequest(generation)
	request.Budget.Bytes = 1
	report, err := inspector.ObserveInventoryDrift(f.ctx, request)
	if reads != 2 || !changed || changeErr != nil {
		t.Fatal("the source inventory did not reach its fresh final provider check", reads, changeErr)
	}
	if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
		t.Fatal("a stale provider disclosed even an over-budget inventory result", err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != afterMutation {
		t.Fatal("over-budget inventory inspection changed generation or protected effects")
	}
}

func TestNativeDirectoryUserInventoryDriftRetainsOriginalPolicyDeadline(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687})
	f := x.provider.f
	user, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: user.ETag,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)}); err != nil {
		t.Fatal(err)
	}
	generation := x.start(t)
	authorize := directoryUserInventoryInspectionPolicy(x)
	var deadline time.Time
	decisions := 0
	policy := directoryUserPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decisions++
		evidence, err := authorize(ctx, d, epoch)
		deadline = d.Request.Environment.Time.Add(500 * time.Millisecond)
		evidence.ValidUntil = deadline
		return evidence, err
	})
	reads := 0
	tracer := directoryUserDriftAttributionTrace{read: func(ctx context.Context, _ pgx.TraceQueryStartData) {
		reads++
		select {
		case <-time.After(time.Until(deadline) + 10*time.Millisecond):
		case <-ctx.Done():
		}
	}}
	inspector := directoryUserInventoryTracedInspector(t, x, tracer, policy)
	before := captureDirectoryUserInventoryDriftState(t, x)
	report, err := inspector.ObserveInventoryDrift(f.ctx, directoryUserInventoryDriftRequest(generation))
	if decisions != 1 || reads != 1 || time.Now().Before(deadline) || err == nil || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
		t.Fatal("inventory inspection renewed policy evidence or outlived its original exclusive deadline", decisions, reads, err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("expired inventory inspection changed protected native state")
	}
}
