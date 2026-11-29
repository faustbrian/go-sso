//go:build integration

package postgres_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
)

func TestNativeProviderDeletionAuthorizationDeniesOldRole(t *testing.T) {
	x, provider := newNativeProviderDeletionFixture(t)
	f := x.f
	f.dynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 2,
		Catalog: []organization.Permission{{ID: "project-view", Action: "project.view", ResourceType: "project"}}}
	f.compose(t)
	statements, err := json.Marshal([]organization.RoleStatement{{PermissionID: "project-view", ResourceID: "one", Effect: authorization.Allow}})
	if err != nil {
		t.Fatal(err)
	}
	tenant, org := string(x.proof.TenantID), string(x.proof.OrganizationID)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.custom_roles
 (tenant_id,organization_id,role_id,name,version,state,statements)
 VALUES($1,$2,'provider-reader','Provider reader',1,'active',$3)`, tenant, org, statements); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source(
 tenant_id,organization_id,provider_id,metadata_version,COALESCE(metadata_mapping_version,mapping_version),enabled)
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, tenant, org, string(provider)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.provider_role_grants
 (tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
 SELECT s.tenant_id,s.organization_id,m.user_id,s.provider_id,s.generation,s.mapping_version,m.version,now(),now(),ARRAY['provider-reader']
 FROM organization.provider_role_sources s JOIN organization.memberships m USING(tenant_id,organization_id)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3 AND m.user_id='owner'`, tenant, org, string(provider)); err != nil {
		t.Fatal(err)
	}
	reader, err := organizationpg.NewRepositoryWithProviderRoleGrants(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	permission, err := organization.NewService(f.sessions, reader, fixturePolicy{}, f.configuration.Core)
	if err != nil {
		t.Fatal(err)
	}
	assertPermission := func(want authorization.Outcome) {
		t.Helper()
		view, err := f.service.Get(f.ctx, organization.ReadRequest{Authentication: f.auth(tenant, "owner"), OrganizationID: x.proof.OrganizationID, CorrelationID: "provider-denial"})
		if err != nil {
			t.Fatal(err)
		}
		decision, err := permission.CheckPermission(f.ctx, organization.PermissionCheckRequest{Authentication: f.auth(tenant, "owner"),
			OrganizationID: x.proof.OrganizationID, OrganizationVersion: view.Organization.Version,
			Action: "project.view", ResourceType: "project", ResourceID: "one", CorrelationID: "provider-denial"})
		if err != nil || decision.Outcome != want {
			t.Fatalf("native provider role permission=%v, want=%v: %v", decision.Outcome, want, err)
		}
	}
	assertPermission(authorization.Allow)
	deleted, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3})
	if err != nil || deleted.Cascade.Validate() != nil {
		t.Fatal(err)
	}
	assertPermission(authorization.Deny)
	var retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role_ids=ARRAY['provider-reader']
 FROM organization.provider_role_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND user_id='owner'`, tenant, org, string(provider)).Scan(&retained); err != nil || !retained {
		t.Fatal("admission must deny original retained role authority without erasing provenance", err)
	}
}
