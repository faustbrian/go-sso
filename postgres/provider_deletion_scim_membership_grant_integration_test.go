//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type nativeSCIMMembershipGrantFixture struct {
	base         nativeSCIMRetirementFixture
	organization uint64
	target       ssopg.ProviderDeletionSCIMMembershipGrantTarget
	scope        organizationpg.DirectoryMembershipSource
	preserved    string
}

func newNativeSCIMMembershipGrantFixture(t *testing.T) nativeSCIMMembershipGrantFixture {
	t.Helper()
	x := newNativeSCIMMembershipRemovalFixture(t, false)
	f := x.x.f
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.provider_role_sources
 (tenant_id,organization_id,provider_id,generation,mapping_version,active)
 VALUES($1,$2,'surviving-provider',3,4,true),($1,$2,'inactive-provider',3,4,false)`,
		string(scimRetirementTenant), string(scimRetirementOrg)); err != nil {
		t.Fatal("seed independently active and inactive retained provider sources", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
 VALUES($1,$2,'member',1,'surviving-provider','surviving-connection','surviving-resource',5,true),
 ($1,$2,'member',1,'inactive-provider','surviving-connection','surviving-resource',5,true)`,
		string(scimRetirementTenant), string(scimRetirementOrg)); err != nil {
		t.Fatal("seed exact independent contribution in the same current member incarnation", err)
	}
	peer := organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{
		Source: organizationpg.DirectoryMembershipSource{TenantID: scimRetirementTenant, OrganizationID: scimRetirementOrg,
			ProviderID: "surviving-provider", ConnectionID: "surviving-connection", ResourceID: "surviving-resource", UserID: "member"},
		ExpectedVersion: 5, SourceGeneration: 3, MappingVersion: 4,
	}
	out := nativeSCIMMembershipGrantFixture{base: x.x, organization: x.organization,
		target: ssopg.ProviderDeletionSCIMMembershipGrantTarget{ConnectionID: organization.ID(x.target.ConnectionID), ResourceID: organization.ID(x.target.ResourceID),
			UserID: x.target.UserID, MemberVersion: 1, ExpectedVersion: 1, Survivor: peer},
		scope: organizationpg.DirectoryMembershipSource{TenantID: scimRetirementTenant, OrganizationID: scimRetirementOrg,
			ProviderID: organization.ID(x.x.provider), ConnectionID: organization.ID(x.target.ConnectionID), ResourceID: organization.ID(x.target.ResourceID), UserID: "member"}}
	out.preserved = nativeSCIMMembershipGrantPreserved(t, out)
	return out
}

func nativeSCIMMembershipGrantPreserved(t *testing.T, x nativeSCIMMembershipGrantFixture) string {
	t.Helper()
	var snapshot string
	if err := x.base.f.pool.Raw().QueryRow(x.base.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'sources',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources p),
 'roles',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(CASE WHEN g.tenant_id=$1 AND g.organization_id=$2 AND g.provider_id=$3 AND g.connection_id=$4 AND g.user_id=$5 AND g.member_version=$6::numeric THEN to_jsonb(g)-'active'-'version' ELSE to_jsonb(g) END ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants g),
 'authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.base.provider), string(x.target.ConnectionID), string(x.target.UserID), strconv.FormatUint(x.target.MemberVersion, 10)).Scan(&snapshot); err != nil {
		t.Fatal("snapshot unchanged membership, policy epochs, independent grants, holds and consumers", err)
	}
	return snapshot
}

func assertNativeSCIMMembershipGrant(t *testing.T, x nativeSCIMMembershipGrantFixture, retired bool) {
	t.Helper()
	view, err := x.base.config.Organizations.ObserveDirectoryMembershipAttribution(x.base.f.ctx, x.scope)
	version := x.target.ExpectedVersion
	if retired {
		version++
	}
	if err != nil || view.Membership.ContributionActive == retired || view.Membership.ContributionVersion != version ||
		!view.Membership.Member.Active || view.Membership.Member.Version != 1 || view.Membership.Member.AuthorizationVersion != 1 ||
		view.OrganizationVersion != x.organization || view.CredentialVersion != 1 || !view.OtherSource || view.Local {
		t.Fatal("owning source-attribution query did not preserve current member access and epochs", err)
	}
	if nativeSCIMMembershipGrantPreserved(t, x) != x.preserved {
		t.Fatal("source retirement changed member access, scoped epochs, another grant, SCIM data, holds or deletion consumers")
	}
}

func TestNativeProviderDeletionSCIMMembershipGrantRetirementPreservesAccessAndReplay(t *testing.T) {
	x := newNativeSCIMMembershipGrantFixture(t)
	f, c := x.base.f, x.base.cascade
	assertNativeSCIMMembershipGrant(t, x, false)
	for _, denied := range []struct {
		name, actor    string
		deny, selected bool
		provider       sso.ProviderID
		cascade        organization.CascadeID
		generation     uint64
	}{
		{"unselected", "owner", false, false, x.base.provider, c.CascadeID, c.Generation},
		{"policy", "owner", true, true, x.base.provider, c.CascadeID, c.Generation},
		{"member", "member", false, true, x.base.provider, c.CascadeID, c.Generation},
		{"provider", "owner", false, true, "independent-provider", c.CascadeID, c.Generation},
		{"cascade", "owner", false, true, x.base.provider, organization.CascadeID(commandID(t)), c.Generation},
		{"generation", "owner", false, true, x.base.provider, c.CascadeID, c.Generation + 1},
	} {
		t.Run(denied.name, func(t *testing.T) {
			admin := nativeSCIMRetirementAdmin(t, x.base, f.pool, denied.actor, denied.deny, denied.selected)
			result, err := admin.RetireProviderSCIMMembershipGrant(f.ctx, denied.provider, denied.cascade, denied.generation, x.target, "")
			if !errors.Is(err, sso.ErrForbidden) || result.Feature != nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unselected or unauthorized scope disclosed an access-preserving source retirement", err)
			}
			assertNativeSCIMMembershipGrant(t, x, false)
		})
	}
	for _, denied := range []struct {
		name   string
		change func(*ssopg.ProviderDeletionSCIMMembershipGrantTarget)
	}{
		{"foreign-connection", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) {
			v.ConnectionID = organization.ID(scimRetirementForeign)
		}},
		{"foreign-resource", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.ResourceID = "Retained-resource" }},
		{"foreign-user", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.UserID = "owner" }},
		{"future-incarnation", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.MemberVersion++ }},
		{"stale-grant", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.ExpectedVersion++ }},
		{"missing-survivor", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) {
			v.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{}
		}},
		{"same-provider-sibling", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) {
			v.Survivor.Source.ProviderID = organization.ID(x.base.provider)
			v.Survivor.Source.ConnectionID = organization.ID(scimRetirementSibling)
			v.Survivor.Source.ResourceID = "old-sibling-resource"
			v.Survivor.ExpectedVersion = 4
		}},
		{"inactive-source", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) {
			v.Survivor.Source.ProviderID = "inactive-provider"
		}},
		{"foreign-survivor-organization", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) {
			v.Survivor.Source.OrganizationID = scimRemovalOtherOrg
		}},
		{"foreign-survivor-user", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.Survivor.Source.UserID = "owner" }},
		{"foreign-survivor-resource", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) {
			v.Survivor.Source.ResourceID = "other-resource"
		}},
		{"stale-survivor-grant", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.Survivor.ExpectedVersion++ }},
		{"stale-survivor-source", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.Survivor.SourceGeneration++ }},
		{"stale-survivor-mapping", func(v *ssopg.ProviderDeletionSCIMMembershipGrantTarget) { v.Survivor.MappingVersion++ }},
	} {
		t.Run(denied.name, func(t *testing.T) {
			target := x.target
			denied.change(&target)
			admin := nativeSCIMRetirementAdmin(t, x.base, f.pool, "owner", false, true)
			result, err := admin.RetireProviderSCIMMembershipGrant(f.ctx, x.base.provider, c.CascadeID, c.Generation, target, "")
			if err == nil {
				t.Fatal("foreign source, stale incarnation or false independent survivor admitted retirement")
			}
			assertNativeSCIMRetirementWithholdsSuccess(t, result)
			assertNativeSCIMMembershipGrant(t, x, false)
		})
	}
	admin := nativeSCIMRetirementAdmin(t, x.base, f.pool, "owner", false, true)
	result, err := admin.RetireProviderSCIMMembershipGrant(f.ctx, x.base.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("native SSO command did not retire exact contribution while preserving independent member access", err)
	}
	wantRecord, err := (organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope{Source: x.scope, MemberVersion: x.target.MemberVersion}).RecordID()
	if err != nil || result.Binding.RecordID != wantRecord {
		t.Fatal("retirement lost exact contribution-incarnation journal correlation", err)
	}
	assertNativeSCIMMembershipGrant(t, x, true)
	restarted := nativeSCIMRetirementAdmin(t, x.base, f.pool, "owner", false, true)
	replay, err := restarted.RetireProviderSCIMMembershipGrant(f.ctx, x.base.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("fresh service failed to recover original source-retirement command and result", err)
	}
	assertNativeSCIMMembershipGrant(t, x, true)
}
