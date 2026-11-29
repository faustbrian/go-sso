//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const scimRemovalOtherOrg = organization.ID("AAAAAAAAAAAAAAAAAAAACA")

type nativeSCIMMembershipRemovalFixture struct {
	x              nativeSCIMRetirementFixture
	target         ssopg.ProviderDeletionSCIMMembershipTarget
	organization   uint64
	preserved      string
	authorityScope string
}

func newNativeSCIMMembershipRemovalFixture(t *testing.T, retire bool) nativeSCIMMembershipRemovalFixture {
	t.Helper()
	x := newNativeSCIMRetirementFixture(t)
	f := x.f
	steps, err := (organizationpg.DirectoryMembershipMigrationSource{Version: 890}).Load(f.ctx)
	if err != nil {
		t.Fatal("load directory contribution provenance", err)
	}
	for _, step := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install directory contribution provenance", err)
		}
	}
	// These are retained pre-existing directory facts, not provider-deletion
	// evidence. The reused fixture installs the real projection histories before
	// registration and commits the original provider tombstone itself.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 VALUES($1,$2,'scim-removal-conserved','Conserved organization','active',1,2,1,1)`, string(scimRetirementTenant), string(scimRemovalOtherOrg)); err != nil {
		t.Fatal("seed unrelated organization", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships
 (tenant_id,organization_id,user_id,role,state,version,authorization_version)
 VALUES($1,$2,'owner','owner','active',1,1),($1,$2,'member','member','active',1,1)`, string(scimRetirementTenant), string(scimRemovalOtherOrg)); err != nil {
		t.Fatal("seed the same users' unrelated memberships", err)
	}
	for _, actor := range []identity.UserID{"owner", "member"} {
		scope, err := organizationpg.OrganizationAuthorityScope(scimRetirementTenant, scimRemovalOtherOrg, actor)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authoritypg.InitializeAuthority(f.ctx, f.pool.Raw(), scope, time.Second); err != nil {
			t.Fatal("initialize unrelated membership authority", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
 VALUES($1,$2,'member',1,$3,$4,'retained-resource',1,true),
 ($1,$2,'member',1,$3,$5,'old-sibling-resource',4,false),
 ($1,$2,'owner',1,$3,$5,'owner-sibling-resource',3,true),
 ($1,$6,'member',1,'independent-provider',$7,'other-organization-resource',5,true)`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider), string(scimRetirementConnection),
		string(scimRetirementSibling), string(scimRemovalOtherOrg), string(scimRetirementForeign)); err != nil {
		t.Fatal("seed sole current member source and unrelated retained contributions", err)
	}
	if retire {
		service := nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true)
		result, err := service.RetireProviderSCIMConnection(f.ctx, x.provider, x.cascade.CascadeID, x.cascade.Generation, scimRetirementConnection, 1, "")
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuinely retire the exact managed connection before member removal", err)
		}
	}
	scope, err := organizationpg.OrganizationAuthorityScope(scimRetirementTenant, scimRetirementOrg, "member")
	if err != nil {
		t.Fatal(err)
	}
	out := nativeSCIMMembershipRemovalFixture{x: x, authorityScope: scope.PolicyNamespace,
		target: ssopg.ProviderDeletionSCIMMembershipTarget{ConnectionID: scimRetirementConnection, ResourceID: "retained-resource", UserID: "member",
			ConnectionVersion: 2, ResourceVersion: 1, MemberVersion: 1, ContributionVersion: 1}}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`,
		string(scimRetirementTenant), string(scimRetirementOrg)).Scan(&out.organization); err != nil {
		t.Fatal("observe original organization policy version", err)
	}
	out.preserved = nativeSCIMMembershipRemovalPreserved(t, out)
	return out
}

func nativeSCIMMembershipRemovalPreserved(t *testing.T, x nativeSCIMMembershipRemovalFixture) string {
	t.Helper()
	var state string
	if err := x.x.f.pool.Raw().QueryRow(x.x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'sources',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources p),
 'role_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'organizations',(SELECT jsonb_agg(CASE WHEN o.tenant_id=$1 AND o.organization_id=$2 THEN to_jsonb(o)-'version'-'member_count' ELSE to_jsonb(o) END ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(CASE WHEN m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id='member' THEN to_jsonb(m)-'state'-'version'-'authorization_version' ELSE to_jsonb(m) END ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(CASE WHEN g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id='member' AND g.member_version=1 AND g.provider_id=$3 AND g.connection_id=$4 THEN to_jsonb(g)-'version'-'active' ELSE to_jsonb(g) END ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants g),
 'authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a WHERE NOT(a.tenant_id=$1 AND a.policy_namespace=$5 AND a.subject_id='member')),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), string(scimRetirementConnection), x.authorityScope).Scan(&state); err != nil {
		t.Fatal("snapshot non-target organization, identity, SCIM, holds and deletion consumers", err)
	}
	return state
}

func assertNativeSCIMMembershipRemoval(t *testing.T, x nativeSCIMMembershipRemovalFixture, removed bool) {
	t.Helper()
	memberState, version, members, orgVersion := "active", "1", 2, x.organization
	if removed {
		memberState, version, members, orgVersion = "removed", "2", 1, orgVersion+1
	}
	var exact bool
	if err := x.x.f.pool.Raw().QueryRow(x.x.f.ctx, `SELECT
 m.state=$6 AND m.version::text=$7 AND m.authorization_version::text=$7
 AND a.version::text=$7 AND g.active=$8 AND g.version::text=$7
 AND o.version::text=$9 AND o.member_count=$10 AND o.owner_count=1 AND o.credential_version=1
 FROM organization.memberships m JOIN organization.organizations o USING(tenant_id,organization_id)
 JOIN organization.directory_membership_grants g USING(tenant_id,organization_id,user_id)
 JOIN authorization_subject_authorities a ON a.tenant_id=m.tenant_id AND a.subject_id=m.user_id AND a.policy_namespace=$5
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id='member'
 AND g.member_version=1 AND g.provider_id=$3 AND g.connection_id=$4`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), string(scimRetirementConnection), x.authorityScope,
		memberState, version, !removed, strconv.FormatUint(orgVersion, 10), members).Scan(&exact); err != nil || !exact {
		t.Fatal("exact contribution, member, scoped authority, organization epoch and count successors", err)
	}
	if nativeSCIMMembershipRemovalPreserved(t, x) != x.preserved {
		t.Fatal("member removal changed unrelated access, retained SCIM data, global identity/session, provider holds or deletion consumers")
	}
}

func TestNativeProviderDeletionSCIMMembershipRemovalRequiresSelectionAndCurrentScope(t *testing.T) {
	x := newNativeSCIMMembershipRemovalFixture(t, true)
	f, c := x.x.f, x.x.cascade
	for _, denied := range []struct {
		name, actor string
		policy      bool
		selected    bool
		provider    sso.ProviderID
		cascade     organization.CascadeID
		generation  uint64
	}{
		{"unselected", "owner", false, false, x.x.provider, c.CascadeID, c.Generation},
		{"policy", "owner", true, true, x.x.provider, c.CascadeID, c.Generation},
		{"member", "member", false, true, x.x.provider, c.CascadeID, c.Generation},
		{"provider", "owner", false, true, "independent-provider", c.CascadeID, c.Generation},
		{"cascade", "owner", false, true, x.x.provider, organization.CascadeID(commandID(t)), c.Generation},
		{"generation", "owner", false, true, x.x.provider, c.CascadeID, c.Generation + 1},
	} {
		t.Run(denied.name, func(t *testing.T) {
			service := nativeSCIMRetirementAdmin(t, x.x, f.pool, denied.actor, denied.policy, denied.selected)
			result, err := service.RemoveProviderSCIMMembership(f.ctx, denied.provider, denied.cascade, denied.generation, x.target, "")
			if !errors.Is(err, sso.ErrForbidden) || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil {
				t.Fatal("unselected or unauthorized current deletion scope disclosed member removal", err)
			}
			assertNativeSCIMMembershipRemoval(t, x, false)
		})
	}
	for _, denied := range []struct {
		name   string
		change func(*ssopg.ProviderDeletionSCIMMembershipTarget)
	}{
		{"foreign-connection", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.ConnectionID = scimRetirementForeign }},
		{"stale-connection", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.ConnectionVersion++ }},
		{"foreign-resource", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.ResourceID = "unrelated-resource" }},
		{"foreign-user", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.UserID = "owner" }},
		{"stale-resource", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.ResourceVersion++ }},
		{"stale-member", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.MemberVersion++ }},
		{"stale-contribution", func(v *ssopg.ProviderDeletionSCIMMembershipTarget) { v.ContributionVersion++ }},
	} {
		t.Run(denied.name, func(t *testing.T) {
			target := x.target
			denied.change(&target)
			service := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
			result, err := service.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, target, "")
			if err == nil {
				t.Fatal("foreign or stale retained source must not remove the current member")
			}
			assertNativeSCIMRetirementWithholdsSuccess(t, result)
			assertNativeSCIMMembershipRemoval(t, x, false)
		})
	}
	service := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	result, err := service.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("authorized original SSO Work must remove the last managed member source", err)
	}
	assertNativeSCIMMembershipRemoval(t, x, true)
	restarted := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	replay, err := restarted.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("fresh service must recover the original member removal command and result", err)
	}
	assertNativeSCIMMembershipRemoval(t, x, true)
}

func TestNativeProviderDeletionSCIMMembershipRemovalRejectsActiveConnectionAndOtherCurrentSource(t *testing.T) {
	for _, scenario := range []string{"active-connection", "other-current-source"} {
		t.Run(scenario, func(t *testing.T) {
			x := newNativeSCIMMembershipRemovalFixture(t, scenario != "active-connection")
			f, c := x.x.f, x.x.cascade
			if scenario == "active-connection" {
				x.target.ConnectionVersion = 1
			} else {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_membership_grants SET active=true
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id='member' AND connection_id=$3`,
					string(scimRetirementTenant), string(scimRetirementOrg), string(scimRetirementSibling)); err != nil {
					t.Fatal("retain a genuine current contribution from the unretired sibling", err)
				}
				x.preserved = nativeSCIMMembershipRemovalPreserved(t, x)
			}
			service := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
			result, err := service.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
			if err == nil {
				t.Fatal("active connection or another current contribution must prevent member removal")
			}
			assertNativeSCIMRetirementWithholdsSuccess(t, result)
			assertNativeSCIMMembershipRemoval(t, x, false)
		})
	}
}

func TestNativeProviderDeletionSCIMMembershipRemovalLostCommitRecoversOriginal(t *testing.T) {
	x := newNativeSCIMMembershipRemovalFixture(t, true)
	f, c := x.x.f, x.x.cascade
	pool, fault := providerLossPool(t, f, "UPDATE organization.memberships")
	lossy := nativeSCIMRetirementAdmin(t, x.x, pool, "owner", false, true)
	result, err := lossy.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" {
		t.Fatal("actual member UPDATE COMMIT reply loss must preserve original command custody", err)
	}
	assertNativeSCIMRetirementWithholdsSuccess(t, result)
	assertNativeSCIMMembershipRemoval(t, x, true)
	service := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	original, err := service.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || original.Binding.CommandID != unknown.CommandID || original.Feature == nil || original.Feature.BeforeVersion != 1 || original.Feature.AfterVersion != 2 {
		t.Fatal("fresh authorized service must recover the actual original committed member removal", err)
	}
	if result, err := service.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, unknown.CommandID); err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil {
		t.Fatal("committed unknown command must not authorize a failed-command retry", err)
	}
	restarted := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	replay, err := restarted.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || !reflect.DeepEqual(replay, original) {
		t.Fatal("restart replay must preserve the original result without duplicate removal", err)
	}
	var audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-deletion.remove-scim-membership' AND outcome=1 AND subject_id=$1),
 (SELECT count(*) FROM outbox_messages WHERE topic='organization.provider_directory_membership.removed.v1')`, original.Binding.RecordID).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
		t.Fatal("lost reply recovery must retain one exact successful removal audit and lifecycle event", err)
	}
	policy := scimpg.SSOProviderDeletionManagedMembershipRemovalScope{
		Scope: scim.ConnectionScope{TenantID: scimRetirementTenant, OrganizationID: scimRetirementOrg,
			ProviderID: scim.ProviderID(x.x.provider), ProviderConnectionID: x.target.ConnectionID},
		CascadeID: identity.CascadeID(c.CascadeID), CascadeGeneration: c.Generation,
		ResourceID: x.target.ResourceID, UserID: x.target.UserID, ConnectionVersion: x.target.ConnectionVersion,
		ResourceVersion: x.target.ResourceVersion, MemberVersion: x.target.MemberVersion, ContributionVersion: x.target.ContributionVersion,
	}
	if original.Binding.RecordID == "" || original.Binding.RecordID != policy.RecordID() {
		t.Fatal("committed removal must retain exact resource correlation")
	}
	assertNativeSCIMMembershipRemoval(t, x, true)
}
