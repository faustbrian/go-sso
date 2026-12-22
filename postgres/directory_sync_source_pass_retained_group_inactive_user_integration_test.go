//go:build integration

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// An IdP that deactivates or deletes a User usually keeps it in its Groups.
// The selected pass must withdraw this connection's team grant, and the team
// role of a role-bearing Group, from such a Group edge, while every other
// contribution stays as it was. users[1] is listed by the ordinary Group and
// users[0] by the role-bearing Group.
func TestNativeDirectorySourcePassRetainedGroupWithdrawsListedInactiveUser(t *testing.T) {
	for _, tc := range []struct {
		name    string
		target  int
		deleted bool
	}{{"ordinary-inactive", 1, false}, {"ordinary-deleted", 1, true}, {"role-inactive", 0, false}, {"role-deleted", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var target string
			x := newDirectorySourcePassRetainedGroupFixtureWith(t, func(t *testing.T, j directoryMixedJourney) {
				t.Helper()
				target = j.users[tc.target]
				deprovisionListedGroupMember(t, j, target, tc.deleted)
			})
			j, f := x.journey, x.journey.fixture.provider.f
			selector, ok := any(j.fixture.sync).(interface {
				WithSCIMSourcePassGroupWithdrawal(*scimpostgres.GroupsService) (*ssopg.DirectorySyncService, error)
			})
			if !ok {
				t.Fatal("native Start cannot explicitly select retained ordinary Group withdrawal")
			}
			installDirectorySourcePassRetainedGroupSchema(t, j)
			// A selected pass records each role child's organization successor;
			// the role-bearing Group's withdrawal needs that installed history.
			successor, err := (organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 706}).Load(f.ctx)
			if err != nil || len(successor) != 1 {
				t.Fatal("load the organization role successor history", err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, successor[0].UpSQL()); err != nil {
				t.Fatal("install the organization role successor history", err)
			}
			local, err := j.fixture.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: j.fixture.bearer, ResourceID: j.fixture.userID})
			if err != nil || local.Status != 200 {
				t.Fatal(err)
			}
			setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.fixture.userID, local.ETag, true)
			selected, err := selector.WithSCIMSourcePassGroupWithdrawal(j.config.Source)
			if err != nil {
				t.Fatal(err)
			}
			started, err := selected.Start(f.ctx, x.start)
			if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("select the next native generation", err)
			}
			j.generation = started.Generation
			denyFinish := false
			// The Users lane deprovisions this connection's User contribution
			// first; the journey's policy only admits Users.
			journey := j.config.Authorization
			deprovision := directoryServicePolicy(func(d authorization.DecisionContext) bool {
				if d.Request.Action == authorization.Action(sso.DirectoryUserDeprovisionOperation().OperationID) {
					return d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor &&
						d.Request.Tenant == authorization.TenantID(j.scope.TenantID)
				}
				decision, err := journey.Decide(f.ctx, d)
				return err == nil && decision.Outcome == authorization.Allow
			})
			var policy authorization.Service = directoryFinishOwnerPolicy{
				prior:  directorySourcePassAdvancePolicy{prior: deprovision, tenant: j.scope.TenantID, generation: j.generation.ID},
				tenant: j.scope.TenantID, generation: j.generation.ID, deny: &denyFinish,
			}
			j.config.Authorization = policy
			j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				decision, err := policy.Decide(ctx, d)
				return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision, ActorAuthorizationVersion: epoch,
					ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
			})
			before := directorySourcePassRetainedGrantState(t, j, target)
			var roles int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.directory_team_role_grants WHERE user_id=$1`, target).Scan(&roles); err != nil || (tc.target == 0) != (roles != 0) {
				t.Fatal("the fixture must give only the role-bearing Group's User a team role", roles, err)
			}
			budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
			request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: j.generation.ID, ProviderID: j.generation.Provider,
				ExpectedVersion: j.generation.Version, UserBudget: budget, GroupBudget: budget, MaximumEdges: 128}
			retained := false
			for page := 0; page < 16; page++ {
				current, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
				if err != nil {
					t.Fatal(err)
				}
				frontier := directorySourcePassAdvanceFrontier(t, j, current)
				if frontier.Phase == "inventory-exhausted" {
					break
				}
				if page == 15 {
					t.Fatal("selected pass did not exhaust its retained parents")
				}
				if !retained && frontier.Phase == "retained-groups-start" {
					policy = directorySourcePassRetainedGroupPolicy(t, j, policy)
					j.config.Authorization = policy
					retained = true
				}
				request.ExpectedVersion = current.Version
				if _, err := discoveredGroupWithdrawalWorker(t, j, f.pool).AdvanceSourcePassPage(f.ctx, request); err != nil {
					t.Fatal("advance the selected pass", frontier.Phase, err)
				}
			}
			if !retained {
				t.Fatal("selected pass bypassed the retained-parent phase")
			}
			var member bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='active' FROM organization.memberships WHERE user_id=$1`, target).Scan(&member); err != nil || !member {
				t.Fatal("the fixture did not preserve the organization member", err)
			}
			var grants, active int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER (WHERE active) FROM organization.directory_team_grants
 WHERE user_id=$1 AND group_id NOT LIKE '!legacy-page-%'`, target).Scan(&grants, &active); err != nil || grants == 0 || active != 0 {
				t.Fatal("the deprovisioned User kept this connection's team grant from a Group that still lists it", grants, active, err)
			}
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.directory_team_role_grants WHERE user_id=$1`, target).Scan(&roles); err != nil || roles != 0 {
				t.Fatal("the deprovisioned User kept the team role of a Group that still lists it", roles, err)
			}
			if got := directorySourcePassRetainedGrantState(t, j, target); got != before {
				t.Fatal("the pass changed a grant other than the deprovisioned User's listed ordinary contributions", before, got)
			}
			finished, err := discoveredGroupWithdrawalWorker(t, j, f.pool).FinishSourcePass(f.ctx, j.generation.ID, j.generation.Provider)
			if err != nil || finished.Generation.State != ssopg.DirectorySyncFinished {
				t.Fatal("exhausted selected pass could not finish", err)
			}
		})
	}
}

// deprovisionListedGroupMember deactivates or deletes the target User through
// public SCIM. Unlike withdrawDiscoveredGroupMember, the Group keeps its edge.
func deprovisionListedGroupMember(t *testing.T, j directoryMixedJourney, target string, deleted bool) {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	// Keep the User an organization member through another connection's
	// contribution, so withdrawing this connection's User contribution leaves
	// the member, and its team grants, in place. Only this row is synthetic.
	preserved, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants
 SELECT (jsonb_populate_record(NULL::organization.directory_membership_grants, to_jsonb(g)||'{"connection_id":"preserving-connection"}')).*
 FROM organization.directory_membership_grants g WHERE user_id=$1 AND active`, target)
	if err != nil || preserved.RowsAffected() != 1 {
		t.Fatal("preserve the member through another directory contribution", err)
	}
	current, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: target})
	if err != nil || current.Status != 200 {
		t.Fatal(err)
	}
	if !deleted {
		setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, target, current.ETag, false)
		return
	}
	response, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: x.bearer, ResourceID: target, IfMatch: current.ETag})
	if err != nil || response.Status != 204 {
		t.Fatal("delete the Group's member through public SCIM", err)
	}
}

// Every team and role grant except the deprovisioned User's own Group
// contributions, which the pass must withdraw.
func directorySourcePassRetainedGrantState(t *testing.T, j directoryMixedJourney, target string) string {
	t.Helper()
	f := j.fixture.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'teams',(SELECT jsonb_agg(jsonb_build_array(group_id,team_id,user_id,active) ORDER BY group_id,user_id) FROM organization.directory_team_grants WHERE user_id<>$1 OR group_id LIKE '!legacy-page-%'),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY group_id,user_id) FROM organization.directory_team_role_grants r WHERE user_id<>$1),
 'local_teams',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id,user_id) FROM organization.team_memberships m))::text`, target).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}
