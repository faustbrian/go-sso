//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type nativeSCIMDirectoryTeamFixture struct {
	x         nativeSCIMRetirementFixture
	target    ssopg.ProviderDeletionSCIMDirectoryTeamTarget
	scope     organizationpg.DirectoryTeamGrantScope
	preserved string
}

func newNativeSCIMDirectoryTeamFixture(t *testing.T) nativeSCIMDirectoryTeamFixture {
	t.Helper()
	x := newNativeSCIMRetirementFixture(t)
	f := x.f
	for _, source := range []migrations.Source{
		organizationpg.TeamMigrationSource{Version: 890}, organizationpg.TeamLifecycleMigrationSource{Version: 891},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 892},
		organizationpg.TeamRoleBindingMigrationSource{Version: 894}, organizationpg.DirectoryTeamRoleMigrationSource{Version: 895},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load existing team provenance history", err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install existing team provenance history", err)
			}
		}
	}
	// Retained fixture facts are not deletion authority. The reused fixture
	// commits its provider tombstone through the actual SSO owner first.
	baseArgs := []any{string(scimRetirementTenant), string(scimRetirementOrg)}
	for _, seed := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES($1,$2,'engineering','Engineering',1),($1,$2,'support','Support',1)`, baseArgs},
		{`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) VALUES($1,$2,'engineering','member','active',1,1)`, baseArgs},
		{`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) VALUES($1,$2,'reader','Reader',1,'active','[]')`, baseArgs},
		{`INSERT INTO organization.team_role_bindings(tenant_id,organization_id,team_id,role_id,version,state) VALUES($1,$2,'engineering','reader',1,'active')`, baseArgs},
		{`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 VALUES($1,$2,$3,$4,'retained-group','engineering','member',1,1,true),
 ($1,$2,$3,$5,'retained-group','engineering','member',3,1,true),
 ($1,$2,$3,$4,'other-group','engineering','member',4,1,true),
 ($1,$2,'independent-provider',$4,'retained-group','engineering','member',5,1,true),
 ($1,$2,$3,$4,'retained-group','support','member',6,1,true),
 ($1,$2,$3,$4,'retained-group','engineering','owner',7,1,true)`,
			[]any{string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider), string(scimRetirementConnection), string(scimRetirementSibling)}},
		{`INSERT INTO organization.directory_team_role_grants(tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 VALUES($1,$2,'member',$3,$4,'retained-group','engineering','retained-resource','reader',1,1,1,1,1)`,
			[]any{string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider), string(scimRetirementConnection)}},
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, seed.query, seed.args...); err != nil {
			t.Fatal("seed exact retained team, role and independent contributions", err)
		}
	}
	out := nativeSCIMDirectoryTeamFixture{x: x,
		target: ssopg.ProviderDeletionSCIMDirectoryTeamTarget{ConnectionID: organization.ID(scimRetirementConnection), GroupID: "retained-group", TeamID: "engineering", UserID: "member", ExpectedVersion: 1},
		scope: organizationpg.DirectoryTeamGrantScope{TenantID: scimRetirementTenant, OrganizationID: scimRetirementOrg,
			ProviderID: organization.ID(x.provider), ConnectionID: organization.ID(scimRetirementConnection), GroupID: "retained-group", TeamID: "engineering", UserID: "member"}}
	out.preserved = nativeSCIMDirectoryTeamPreserved(t, out)
	return out
}

func nativeSCIMDirectoryTeamPreserved(t *testing.T, x nativeSCIMDirectoryTeamFixture) string {
	t.Helper()
	var snapshot string
	if err := x.x.f.pool.Raw().QueryRow(x.x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'sources',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources p),
 'provider_roles',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'teams',(SELECT jsonb_agg(to_jsonb(t) ORDER BY tenant_id,organization_id,team_id) FROM organization.teams t),
 'team_identities',(SELECT jsonb_agg(to_jsonb(t) ORDER BY tenant_id,organization_id,team_id) FROM organization.team_identities t),
 'local_team_members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,team_id,user_id) FROM organization.team_memberships m),
 'team_grants',(SELECT jsonb_agg(CASE WHEN g.tenant_id=$1 AND g.organization_id=$2 AND g.provider_id=$3 AND g.connection_id=$4 AND g.group_id='retained-group' AND g.team_id='engineering' AND g.user_id='member' THEN to_jsonb(g)-'active'-'version' ELSE to_jsonb(g) END ORDER BY tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) FROM organization.directory_team_grants g),
 'team_roles',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id) FROM organization.directory_team_role_grants g),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,role_id) FROM organization.custom_roles r),
 'bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,organization_id,team_id,role_id) FROM organization.team_role_bindings b),
 'direct_roles',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,organization_id,user_id,role_id) FROM organization.role_bindings b),
 'authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), string(scimRetirementConnection)).Scan(&snapshot); err != nil {
		t.Fatal("snapshot independent grants, local access, holds and pending consumers", err)
	}
	return snapshot
}

func assertNativeSCIMDirectoryTeam(t *testing.T, x nativeSCIMDirectoryTeamFixture, retired bool) {
	t.Helper()
	view, err := x.x.config.Organizations.ObserveDirectoryTeamRoleAttribution(x.x.f.ctx, x.scope, "reader")
	version := uint64(1)
	if retired {
		version = 2
	}
	if err != nil || view.Membership.Source == retired || view.Membership.Version != version || !view.Membership.Local ||
		view.CurrentBindingVersion != 1 || view.CurrentRoleVersion != 1 || view.RetainedGrantVersion != 1 || view.RetainedBindingVersion != 1 ||
		view.Retained.Scope != x.scope || view.Retained.RoleID != "reader" {
		t.Fatal("owning role-attribution query did not expose exact grant eligibility and retained role history", err)
	}
	if nativeSCIMDirectoryTeamPreserved(t, x) != x.preserved {
		t.Fatal("retirement changed independent grant, membership, role, identity, session, hold or consumer history")
	}
}

func TestNativeProviderDeletionSCIMDirectoryTeamRetirementPreservesLocalAccessAndReplay(t *testing.T) {
	x := newNativeSCIMDirectoryTeamFixture(t)
	f, c := x.x.f, x.x.cascade
	assertNativeSCIMDirectoryTeam(t, x, false)
	for _, denied := range []struct {
		name, actor    string
		deny, selected bool
		provider       sso.ProviderID
		cascade        organization.CascadeID
		generation     uint64
	}{
		{"unselected", "owner", false, false, x.x.provider, c.CascadeID, c.Generation},
		{"policy", "owner", true, true, x.x.provider, c.CascadeID, c.Generation},
		{"member", "member", false, true, x.x.provider, c.CascadeID, c.Generation},
		{"provider", "owner", false, true, "independent-provider", c.CascadeID, c.Generation},
		{"cascade", "owner", false, true, x.x.provider, organization.CascadeID(commandID(t)), c.Generation},
		{"generation", "owner", false, true, x.x.provider, c.CascadeID, c.Generation + 1},
	} {
		t.Run(denied.name, func(t *testing.T) {
			admin := nativeSCIMRetirementAdmin(t, x.x, f.pool, denied.actor, denied.deny, denied.selected)
			result, err := admin.RetireProviderSCIMDirectoryTeamGrant(f.ctx, denied.provider, denied.cascade, denied.generation, x.target, "")
			if !errors.Is(err, sso.ErrForbidden) || result.Feature != nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unselected or unauthorized deletion scope disclosed a retirement", err)
			}
			assertNativeSCIMDirectoryTeam(t, x, false)
		})
	}
	for _, denied := range []struct {
		name   string
		change func(*ssopg.ProviderDeletionSCIMDirectoryTeamTarget)
	}{
		{"foreign-connection", func(v *ssopg.ProviderDeletionSCIMDirectoryTeamTarget) {
			v.ConnectionID = organization.ID(scimRetirementForeign)
		}},
		{"foreign-group", func(v *ssopg.ProviderDeletionSCIMDirectoryTeamTarget) { v.GroupID = "Retained-group" }},
		{"foreign-team", func(v *ssopg.ProviderDeletionSCIMDirectoryTeamTarget) { v.TeamID = "missing-team" }},
		{"foreign-user", func(v *ssopg.ProviderDeletionSCIMDirectoryTeamTarget) { v.UserID = "missing-member" }},
		{"stale-grant", func(v *ssopg.ProviderDeletionSCIMDirectoryTeamTarget) { v.ExpectedVersion++ }},
	} {
		t.Run(denied.name, func(t *testing.T) {
			target := x.target
			denied.change(&target)
			admin := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
			result, err := admin.RetireProviderSCIMDirectoryTeamGrant(f.ctx, x.x.provider, c.CascadeID, c.Generation, target, "")
			if err == nil {
				t.Fatal("foreign or stale exact grant admitted retirement")
			}
			assertNativeSCIMRetirementWithholdsSuccess(t, result)
			assertNativeSCIMDirectoryTeam(t, x, false)
		})
	}
	admin := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	result, err := admin.RetireProviderSCIMDirectoryTeamGrant(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("authorized original native SSO command must retire only its exact grant", err)
	}
	assertNativeSCIMDirectoryTeam(t, x, true)
	restarted := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	replay, err := restarted.RetireProviderSCIMDirectoryTeamGrant(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("reconstructed original command did not recover its original native result", err)
	}
	assertNativeSCIMDirectoryTeam(t, x, true)
}

func TestNativeProviderDeletionSCIMDirectoryTeamRejectsOldOwnerBearer(t *testing.T) {
	x := newNativeSCIMDirectoryTeamFixture(t)
	f, c := x.x.f, x.x.cascade
	admin := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	if tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization_sessions.sessions SET state='revoked'
 WHERE tenant_id=$1 AND user_id='owner' AND state='active'`, string(scimRetirementTenant)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("establish revoked original operator bearer", err)
	}
	x.preserved = nativeSCIMDirectoryTeamPreserved(t, x)
	result, err := admin.RetireProviderSCIMDirectoryTeamGrant(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err == nil || result.Feature != nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("old operator bearer conferred current retirement authority", err)
	}
	assertNativeSCIMDirectoryTeam(t, x, false)
}
