//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type directoryRetainedRoleInventoryTrace struct {
	read func(context.Context, pgx.TraceQueryStartData)
}

func (t directoryRetainedRoleInventoryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	t.read(ctx, query)
	return ctx
}

func (directoryRetainedRoleInventoryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func directoryRetainedRoleInventoryTracedInspector(t *testing.T, x directoryGroupApplyFixture, config ssopg.DirectorySyncGroupRolesConfig, tracer pgx.QueryTracer) *ssopg.DirectoryGroupRoleSyncService {
	t.Helper()
	f := x.provider.f
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database, c.ConnConfig.Tracer = f.database, tracer
		return nil
	}})
	if err != nil {
		t.Fatal("connect isolated retained-role observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close retained-role observation pool", err)
		}
	})
	provider := x.provider.config
	inspector, err := ssopg.NewDirectoryGroupRoleSyncService(pool, ssopg.DirectoryGroupRoleSyncConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ConnectionID: x.scope.ConnectionID,
		Clock: provider.Clock, MaximumDuration: provider.MaximumDuration, PolicyID: provider.PolicyID, PolicyVersion: provider.PolicyVersion, Coordinator: provider.Coordinator,
	}, config)
	if err != nil {
		t.Fatal("compose traced retained-role inspector", err)
	}
	return inspector
}

func directoryRetainedRoleInventoryQuery(query string) bool {
	return strings.HasPrefix(query, "WITH source AS MATERIALIZED (") && strings.Contains(query, "FROM organization.directory_team_grants")
}

func directoryRetainedRoleAttributionQuery(query string) bool {
	return strings.HasPrefix(query, "SELECT\n EXISTS(SELECT 1 FROM organization.team_memberships local ") && strings.Contains(query, "LEFT JOIN organization.directory_team_role_grants d ")
}

func TestNativeDirectoryRetainedRoleInventoryDriftBoundedExactOwnerReads(t *testing.T) {
	x, config, _ := newDirectoryRetainedRoleInventoryJourney(t)
	g := directoryRetainedRoleInventoryGrant(t, x, config)
	config.ApplyAuthorization = directoryRetainedRoleInventoryPolicy(x)
	inventories, attributions, providers := 0, 0, 0
	tracer := directoryRetainedRoleInventoryTrace{read: func(_ context.Context, q pgx.TraceQueryStartData) {
		switch {
		case directoryRetainedRoleInventoryQuery(q.SQL):
			inventories++
			if !reflect.DeepEqual(q.Args, []any{string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, strconv.FormatUint(g.ProviderVersion, 10), strconv.FormatUint(g.MappingVersion, 10), 128}) {
				t.Fatal("inventory query lost the exact source generation or bounded parent selector")
			}
		case directoryRetainedRoleAttributionQuery(q.SQL):
			attributions++
			if !reflect.DeepEqual(q.Args, []any{string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam, directoryRoleReader, "directory-reader"}) {
				t.Fatal("attribution query lost the independently retained historical native target")
			}
		case strings.HasPrefix(q.SQL, "SELECT metadata_version::text,COALESCE(metadata_mapping_version,mapping_version)::text,enabled"):
			providers++
		}
	}}
	inspector := directoryRetainedRoleInventoryTracedInspector(t, x, config, tracer)
	before := captureDirectoryRoleDriftState(t, x, g.ID)
	report, err := inspector.ObserveRetainedInventoryDrift(x.provider.f.ctx, directoryRetainedRoleInventoryRequest(g))
	if err != nil || !report.Complete || len(report.Roles) != 1 || inventories != 2 || attributions != 2 || providers != 2 {
		t.Fatal("retained-role preview did not use two bounded exact owner snapshots and final provider fences", inventories, attributions, providers, err)
	}
	assertDirectoryRoleDriftUnchanged(t, x, g.ID, before)
}

func TestNativeDirectoryRetainedRoleInventoryDriftRejectsOwnerChanges(t *testing.T) {
	for _, mutation := range []string{"source during second local read", "User revision", "current binding", "retained inventory", "provider", "over-budget provider", "generation", "actor epoch"} {
		t.Run(mutation, func(t *testing.T) {
			var x directoryGroupApplyFixture
			var config ssopg.DirectorySyncGroupRolesConfig
			roleUser := identity.UserID(directoryRoleReader)
			if mutation == "User revision" {
				x, config = newDirectoryRetainedRoleNativeUserJourney(t)
				roleUser = identity.UserID(x.userID)
			} else {
				x, config, _ = newDirectoryRetainedRoleInventoryJourney(t)
			}
			f, ctx := x.provider.f, x.provider.f.ctx
			var userRevision scim.Version
			if mutation == "User revision" {
				user, err := x.native.Execute(ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
				if err != nil {
					t.Fatal(err)
				}
				active, err := x.native.Execute(ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: user.ETag,
					ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)})
				if err != nil || active.Status != 200 {
					t.Fatal("establish explicit current User observation", err)
				}
				userRevision = active.ETag
			}
			g := directoryRetainedRoleInventoryGrant(t, x, config)
			request := directoryRetainedRoleInventoryRequest(g)
			if mutation == "over-budget provider" {
				if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,active,version,organization_member_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,'other-retained-group',team_id,user_id,false,version,organization_member_version FROM organization.directory_team_grants
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam, directoryRoleReader); err != nil {
					t.Fatal("establish bounded source with two retained parents", err)
				}
				request.Limit = 1
			}
			config.ApplyAuthorization = directoryRetainedRoleInventoryPolicy(x)
			inventories, attributions, providers := 0, 0, 0
			changed := false
			var changeErr error
			var afterMutation directoryRoleDriftState
			tracer := directoryRetainedRoleInventoryTrace{read: func(ctx context.Context, q pgx.TraceQueryStartData) {
				localFence, inventoryFence, providerFence := false, false, false
				switch {
				case directoryRetainedRoleInventoryQuery(q.SQL):
					inventories++
					inventoryFence = inventories == 2
				case directoryRetainedRoleAttributionQuery(q.SQL):
					attributions++
					localFence = attributions == 2
				case strings.HasPrefix(q.SQL, "SELECT metadata_version::text,COALESCE(metadata_mapping_version,mapping_version)::text,enabled"):
					providers++
					providerFence = providers == 2
				}
				if changed {
					return
				}
				switch {
				case mutation == "source during second local read" && localFence:
					response, err := x.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: x.groupID, IfMatch: x.groupETag,
						IdempotencyKey: "retained-role-inventory-source-fence", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Directory group","members":[]}`)})
					changeErr, changed = err, err == nil && response.Status == 200 && response.ETag != x.groupETag
				case mutation == "User revision" && localFence:
					response, err := x.native.Execute(ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: userRevision,
						ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"externalId","value":"changed-retained-role-user-revision"}]}`)})
					changeErr, changed = err, err == nil && response.Status == 200 && response.ETag != userRevision
				case mutation == "current binding" && localFence:
					result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.team_role_bindings SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND team_id=$3 AND role_id=$4 AND state='active'`, string(x.scope.TenantID), string(x.scope.OrganizationID), directoryTestTeam, "directory-reader")
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				case mutation == "retained inventory" && inventoryFence:
					result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.directory_team_grants SET active=false WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam, directoryRoleReader)
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				case (mutation == "provider" || mutation == "over-budget provider") && providerFence:
					result, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID)
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				case mutation == "generation" && providerFence:
					result, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET read_count=read_count+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND generation_id=$5`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, string(g.ID))
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				case mutation == "actor epoch" && providerFence:
					epoch, err := authoritypg.AdvanceAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: authorization.TenantID(x.scope.TenantID), PolicyNamespace: directoryTestAuthority, SubjectID: directoryTestActor}, 1, time.Second)
					changeErr, changed = err, err == nil && epoch.Version == 2
				}
				if changed {
					afterMutation = captureDirectoryRetainedRoleUserState(t, x, g.ID, roleUser)
				}
			}}
			inspector := directoryRetainedRoleInventoryTracedInspector(t, x, config, tracer)
			report, err := inspector.ObserveRetainedInventoryDrift(ctx, request)
			if !changed || changeErr != nil {
				t.Fatal("intended native owner did not change at its observation fence", inventories, attributions, providers, changeErr)
			}
			wantErr := sso.ErrDirectoryReconciliation
			if mutation == "provider" || mutation == "over-budget provider" || mutation == "actor epoch" {
				wantErr = sso.ErrForbidden
			}
			if !errors.Is(err, wantErr) || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
				t.Fatal("changed native owner disclosed complete or partial inventory", err)
			}
			if mutation == "over-budget provider" && (inventories != 2 || attributions != 0 || providers != 2) {
				t.Fatal("over-budget preview skipped final authority or disclosed local attribution", inventories, attributions, providers)
			}
			assertDirectoryRetainedRoleUserUnchanged(t, x, g.ID, roleUser, afterMutation)
		})
	}
}

func TestNativeDirectoryRetainedRoleInventoryDriftRetainsOriginalDeadline(t *testing.T) {
	x, config, _ := newDirectoryRetainedRoleInventoryJourney(t)
	g := directoryRetainedRoleInventoryGrant(t, x, config)
	authorize := directoryRetainedRoleInventoryPolicy(x)
	var deadline time.Time
	decisions, reads := 0, 0
	config.ApplyAuthorization = directoryRolePolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decisions++
		evidence, err := authorize(ctx, d, epoch)
		deadline = d.Request.Environment.Time.Add(500 * time.Millisecond)
		evidence.ValidUntil = deadline
		return evidence, err
	})
	tracer := directoryRetainedRoleInventoryTrace{read: func(ctx context.Context, q pgx.TraceQueryStartData) {
		if !directoryRetainedRoleInventoryQuery(q.SQL) {
			return
		}
		reads++
		select {
		case <-time.After(time.Until(deadline) + 10*time.Millisecond):
		case <-ctx.Done():
		}
	}}
	inspector := directoryRetainedRoleInventoryTracedInspector(t, x, config, tracer)
	before := captureDirectoryRoleDriftState(t, x, g.ID)
	report, err := inspector.ObserveRetainedInventoryDrift(x.provider.f.ctx, directoryRetainedRoleInventoryRequest(g))
	if decisions != 1 || reads != 1 || time.Now().Before(deadline) || err == nil || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("preview renewed or outlived its original inspection deadline", decisions, reads, err)
	}
	assertDirectoryRoleDriftUnchanged(t, x, g.ID, before)
}
