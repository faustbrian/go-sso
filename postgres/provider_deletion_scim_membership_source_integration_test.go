//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The policy admits only this fixture's organization reads. Real sessions,
// canonical memberships and their current scoped authority remain native.
type membershipSourceAccessPolicy struct{}

func (membershipSourceAccessPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if c.PolicyRevision == 1 && c.Request.Tenant == authorization.TenantID(scimRetirementTenant) && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == "member" && c.Request.Action == authorization.Action(organization.Get) && (c.Request.Resource.ID == authorization.ResourceID(scimRetirementOrg) || c.Request.Resource.ID == authorization.ResourceID(scimRemovalOtherOrg)) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func nativeSCIMMembershipSourceSnapshot(t *testing.T, x nativeSCIMMembershipRemovalFixture, successors bool) string {
	t.Helper()
	var snapshot string
	if err := x.x.f.pool.Raw().QueryRow(x.x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'organizations',(SELECT jsonb_agg(CASE WHEN $4 AND tenant_id=$1 AND organization_id=$2 THEN to_jsonb(o)-'version'-'member_count' ELSE to_jsonb(o) END ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(CASE WHEN $4 AND tenant_id=$1 AND organization_id=$2 AND user_id='member' THEN to_jsonb(m)-'state'-'version'-'authorization_version' ELSE to_jsonb(m) END ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(CASE WHEN $4 AND tenant_id=$1 AND organization_id=$2 AND user_id='member' AND provider_id=$3 AND member_version=1 AND connection_id IN ($5,$6) THEN to_jsonb(g)-'active'-'version' ELSE to_jsonb(g) END ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants g),
 'authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a WHERE NOT($4 AND tenant_id=$1 AND policy_namespace=$7 AND subject_id='member')),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`, string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), successors, string(scimRetirementConnection), string(scimRetirementSibling), x.authorityScope).Scan(&snapshot); err != nil {
		t.Fatal("snapshot current sources, memberships, scoped epochs and preserved native authority", err)
	}
	return snapshot
}

func TestNativeProviderDeletionSCIMMembershipSourceRetirementThenLastRemoval(t *testing.T) {
	x := newNativeSCIMMembershipRemovalFixture(t, false)
	f, c := x.x.f, x.x.cascade
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest)
 VALUES($1,$2,$3,$4,'old-sibling-resource','member','same-provider-peer',sha256('same-provider-peer'),'same-provider-peer',$5,$6,sha256('peer-user-effect'))`, string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), string(scimRetirementSibling), []byte(`{"userName":"same-provider-peer"}`), string(commandID(t))); err != nil {
		t.Fatal("retain the second managed SCIM User for the same ordinary member", err)
	}
	changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_membership_grants SET active=true
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND user_id='member' AND member_version=1 AND resource_id='old-sibling-resource' AND version=4`, string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), string(scimRetirementSibling))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("seed two current same-provider sources before testing their withdrawal", err)
	}
	admin := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	for _, connection := range []ssopg.ProviderDeletionSCIMMembershipTarget{
		x.target,
		{ConnectionID: scimRetirementSibling, ResourceID: "old-sibling-resource", UserID: "member", ConnectionVersion: 2, ResourceVersion: 1, MemberVersion: 1, ContributionVersion: 4},
	} {
		result, err := admin.RetireProviderSCIMConnection(f.ctx, x.x.provider, c.CascadeID, c.Generation, connection.ConnectionID, 1, "")
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("both real managed connections must retire through the native provider API", err)
		}
	}
	peer := ssopg.ProviderDeletionSCIMMembershipTarget{ConnectionID: scimRetirementSibling, ResourceID: "old-sibling-resource", UserID: "member", ConnectionVersion: 2, ResourceVersion: 1, MemberVersion: 1, ContributionVersion: 4}
	access, err := organization.NewService(f.sessions, x.x.config.Organizations, membershipSourceAccessPolicy{}, f.configuration.Core)
	if err != nil {
		t.Fatal(err)
	}
	authentication := f.auth(string(scimRetirementTenant), "member")
	read := func(org organization.ID, allowed bool) {
		t.Helper()
		_, err := access.Get(f.ctx, organization.ReadRequest{Authentication: authentication, OrganizationID: org, CorrelationID: "same-provider-membership-source"})
		if allowed && err != nil || !allowed && !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("original native bearer current organization access", allowed, err)
		}
	}
	assertState := func(firstRetired, lastRemoved bool) {
		t.Helper()
		firstVersion, memberVersion, peerVersion := "1", "1", "4"
		orgVersion, count := x.organization, 2
		if firstRetired {
			firstVersion = "2"
		}
		if lastRemoved {
			memberVersion, peerVersion = "2", "5"
			orgVersion++
			count--
		}
		var exact bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 m.version::text=$8 AND m.authorization_version::text=$8 AND (m.state='active')=$9
 AND a.version::text=$8 AND o.version::text=$10 AND o.member_count=$11 AND o.owner_count=1 AND o.credential_version=1
 AND g.version::text=$7 AND g.active=$12 AND p.version::text=$13 AND p.active=$9
 FROM organization.memberships m JOIN organization.organizations o USING(tenant_id,organization_id)
 JOIN authorization_subject_authorities a ON a.tenant_id=m.tenant_id AND a.subject_id=m.user_id AND a.policy_namespace=$6
 JOIN organization.directory_membership_grants g ON g.tenant_id=m.tenant_id AND g.organization_id=m.organization_id AND g.user_id=m.user_id AND g.member_version=1 AND g.provider_id=$3 AND g.connection_id=$4
 JOIN organization.directory_membership_grants p ON p.tenant_id=m.tenant_id AND p.organization_id=m.organization_id AND p.user_id=m.user_id AND p.member_version=1 AND p.provider_id=$3 AND p.connection_id=$5
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id='member'`, string(scimRetirementTenant), string(scimRetirementOrg), string(x.x.provider), string(scimRetirementConnection), string(scimRetirementSibling), x.authorityScope, firstVersion, memberVersion, !lastRemoved, strconv.FormatUint(orgVersion, 10), count, !firstRetired, peerVersion).Scan(&exact); err != nil || !exact {
			t.Fatal("exact source, peer, member and authority successors", err)
		}
		read(scimRetirementOrg, !lastRemoved)
		read(scimRemovalOtherOrg, true)
	}
	assertState(false, false)
	conserved := nativeSCIMMembershipSourceSnapshot(t, x, true)
	for _, scenario := range []string{"denied-policy", "foreign-generation", "stale-connection", "stale-contribution", "foreign-resource"} {
		t.Run(scenario, func(t *testing.T) {
			target := x.target
			generation := c.Generation
			service := admin
			switch scenario {
			case "denied-policy":
				service = nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", true, true)
			case "foreign-generation":
				generation++
			case "stale-connection":
				target.ConnectionVersion++
			case "stale-contribution":
				target.ContributionVersion++
			case "foreign-resource":
				target.ResourceID = "foreign-retained-resource"
			}
			before := nativeSCIMMembershipSourceSnapshot(t, x, false)
			result, err := service.RetireProviderSCIMMembershipSource(f.ctx, x.x.provider, c.CascadeID, generation, target, "")
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil && result.Feature.AfterVersion != 0 {
				t.Fatal("denied or stale source withdrawal disclosed success", err)
			}
			if nativeSCIMMembershipSourceSnapshot(t, x, false) != before {
				t.Fatal("rejected source withdrawal changed native authority or retained data")
			}
			assertState(false, false)
		})
	}
	first, err := admin.RetireProviderSCIMMembershipSource(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || first.Validate() != nil || first.Outcome != identity.CommitOutcomeCommitted || first.Feature == nil || first.Feature.BeforeVersion != 1 || first.Feature.AfterVersion != 2 {
		t.Fatal("native pre-last withdrawal must retire only the selected same-provider source", err)
	}
	assertState(true, false)
	if nativeSCIMMembershipSourceSnapshot(t, x, true) != conserved {
		t.Fatal("pre-last withdrawal changed another source, current access, sessions or deletion consumers")
	}
	restarted := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	replay, err := restarted.RetireProviderSCIMMembershipSource(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatal("fresh service did not recover the original pre-last source command", err)
	}
	beforeLast := nativeSCIMMembershipSourceSnapshot(t, x, false)
	refused, err := restarted.RetireProviderSCIMMembershipSource(f.ctx, x.x.provider, c.CascadeID, c.Generation, peer, "")
	if err == nil || refused.Validate() != nil || refused.Outcome != identity.CommitOutcomeNotCommitted || refused.Feature == nil || refused.Feature.AfterVersion != 0 {
		t.Fatal("pre-last API must not consume the remaining sole source", err)
	}
	if wrong, err := restarted.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, peer, refused.Binding.CommandID); err == nil || wrong.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("the last-source operation must not accept a pre-last predecessor", err)
	}
	if nativeSCIMMembershipSourceSnapshot(t, x, false) != beforeLast {
		t.Fatal("last-source refusal partially withdrew effective membership")
	}
	last, err := restarted.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, peer, "")
	if err != nil || last.Validate() != nil || last.Outcome != identity.CommitOutcomeCommitted || last.Feature == nil || last.Feature.BeforeVersion != 4 || last.Feature.AfterVersion != 5 || last.Binding.OperationID == first.Binding.OperationID {
		t.Fatal("distinct native last-source removal must withdraw effective membership", err)
	}
	assertState(true, true)
	if nativeSCIMMembershipSourceSnapshot(t, x, true) != conserved {
		t.Fatal("last-source removal changed unrelated native access, retained SCIM data, sessions or consumers")
	}
	replay, err = nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true).RetireProviderSCIMMembershipSource(f.ctx, x.x.provider, c.CascadeID, c.Generation, x.target, "")
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatal("later last-source removal changed the original pre-last replay", err)
	}
	assertState(true, true)
}
