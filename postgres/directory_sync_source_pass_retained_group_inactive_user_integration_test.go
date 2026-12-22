//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

const preservingConnection = "preserving-connection"

type retainedInactiveUserCase struct {
	name    string
	targets []int // indexes into journey.users: 1 is in the ordinary Group, 0 in the role-bearing Group
	deleted bool
	// lost names the child's SQL whose commit acknowledgement is lost once;
	// a fresh worker must then recover the held page before any inventory read.
	lost string
	// absentRole empties the role-bearing Group while its User stays active:
	// the retained lane must leave that role alone and still finish.
	absentRole bool
	// absent lists the targets whose Group the source also empties, as many
	// IdPs do when they deactivate or delete a User.
	absent []int
	// lateActive reactivates the targets inside the child's own Work, after
	// its Apply fence and before its final fence, with the edge left as
	// selected. The committed inactive-User selector must deny the child with
	// lateErr: the ordinary fence's denial surfaces as reconciliation, the
	// role fence's as forbidden.
	lateActive bool
	lateErr    error
}

// An IdP that deactivates or deletes a User usually keeps it in its Groups.
// The selected pass must withdraw this connection's team grant, and the team
// role of a role-bearing Group, from such a Group edge, while every other
// contribution, including another connection's grant and role for the same
// User, stays as it was.
func TestNativeDirectorySourcePassRetainedGroupWithdrawsListedInactiveUser(t *testing.T) {
	for _, tc := range []retainedInactiveUserCase{
		{name: "ordinary-inactive", targets: []int{1}},
		{name: "ordinary-deleted", targets: []int{1}, deleted: true},
		{name: "role-inactive", targets: []int{0}},
		{name: "role-deleted", targets: []int{0}, deleted: true},
		{name: "ordinary-and-role-on-one-page", targets: []int{0, 1}},
		{name: "ordinary-lost-ack", targets: []int{1}, lost: "UPDATE organization.directory_team_grants"},
		{name: "role-lost-ack", targets: []int{0}, lost: "DELETE FROM organization.directory_team_role_grants"},
		{name: "role-absent-active", absentRole: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runRetainedInactiveUserCase(t, tc)
		})
	}
}

// Many IdPs also remove a deactivated or deleted User from its Groups. The
// selected pass must withdraw this connection's team grant, and team role,
// from such an absent edge too, while every other contribution stays.
func TestNativeDirectorySourcePassRetainedGroupWithdrawsAbsentInactiveUser(t *testing.T) {
	for _, tc := range []retainedInactiveUserCase{
		{name: "ordinary-inactive", targets: []int{1}, absent: []int{1}},
		{name: "ordinary-deleted", targets: []int{1}, absent: []int{1}, deleted: true},
		{name: "role-inactive", targets: []int{0}, absent: []int{0}},
		{name: "role-deleted", targets: []int{0}, absent: []int{0}, deleted: true},
		{name: "ordinary-and-role-on-one-page", targets: []int{0, 1}, absent: []int{0, 1}},
		{name: "absent-role-and-listed-ordinary-on-one-page", targets: []int{0, 1}, absent: []int{0}},
		{name: "absent-ordinary-and-listed-role-on-one-page", targets: []int{0, 1}, absent: []int{1}},
		{name: "ordinary-lost-ack", targets: []int{1}, absent: []int{1}, lost: "UPDATE organization.directory_team_grants"},
		{name: "role-lost-ack", targets: []int{0}, absent: []int{0}, lost: "DELETE FROM organization.directory_team_role_grants"},
		{name: "ordinary-late-active", targets: []int{1}, absent: []int{1}, lateActive: true, lateErr: sso.ErrDirectoryReconciliation},
		{name: "role-late-active", targets: []int{0}, absent: []int{0}, lateActive: true, lateErr: sso.ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runRetainedInactiveUserCase(t, tc)
		})
	}
}

func runRetainedInactiveUserCase(t *testing.T, tc retainedInactiveUserCase) {
	t.Helper()
	var targets []string
	x := newDirectorySourcePassRetainedGroupFixtureWith(t, func(t *testing.T, j directoryMixedJourney) {
		t.Helper()
		for _, i := range tc.targets {
			targets = append(targets, j.users[i])
			deprovisionListedGroupMember(t, j, j.users[i], tc.deleted)
		}
		for _, i := range tc.absent {
			// users[1] is the ordinary Group's only member, users[0] the
			// role-bearing Group's.
			if i == 1 {
				withdrawDiscoveredGroupMember(t, j)
			} else {
				emptyDirectoryRoleGroup(t, j)
			}
		}
		if tc.absentRole {
			emptyDirectoryRoleGroup(t, j)
		}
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
	before := directorySourcePassRetainedGrantState(t, j, targets)
	beforeAll := directorySourcePassRetainedGrantState(t, j, nil)
	owned := directorySourcePassOwnedGrants(t, j, targets)
	if len(targets) != 0 && owned == 0 {
		t.Fatal("the fixture gave the deprovisioned Users no grant of this connection")
	}
	var roleUser string
	for _, i := range tc.targets {
		if i == 0 {
			roleUser = j.users[0]
		}
	}
	if tc.absentRole {
		roleUser = j.users[0]
	}
	if roleUser != "" {
		if n := directorySourcePassOwnedRoles(t, j, roleUser); n != 1 {
			t.Fatal("the fixture must give the role-bearing Group's User this connection's team role", n)
		}
	}
	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: j.generation.ID, ProviderID: j.generation.Provider,
		ExpectedVersion: j.generation.Version, UserBudget: budget, GroupBudget: budget, MaximumEdges: 128}
	retained, recovered := false, false
	var applied []uint64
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
			if tc.lateActive {
				reactivateInsideChildWork(t, j, targets)
			}
		}
		request.ExpectedVersion = current.Version
		if retained && tc.lateActive {
			_, err := discoveredGroupWithdrawalWorker(t, j, f.pool).AdvanceSourcePassPage(f.ctx, request)
			if err == nil {
				continue
			}
			// Outcomes first: the reactivated User must keep this connection's
			// grant and role, and no child may count as applied.
			if n := directorySourcePassOwnedGrants(t, j, targets); n != owned {
				t.Fatal("a child withdrew the team grant of a User reactivated inside its Work", n, owned)
			}
			if roleUser != "" {
				if n := directorySourcePassOwnedRoles(t, j, roleUser); n != 1 {
					t.Fatal("a child removed the team role of a User reactivated inside its Work", n)
				}
			}
			if got := directorySourcePassRetainedGrantState(t, j, nil); got != beforeAll {
				t.Fatal("a denied child changed a team or role grant")
			}
			after, statusErr := j.fixture.sync.Status(f.ctx, j.generation.ID)
			if statusErr != nil || after.AppliedCount != current.AppliedCount {
				t.Fatal("a denied child counted as applied", statusErr)
			}
			if !errors.Is(err, tc.lateErr) {
				t.Fatal("the reactivated User's child was denied by an unexpected check", err)
			}
			return
		}
		if retained && tc.lost != "" && !recovered {
			loss, fault := providerLossPool(t, f, tc.lost)
			unknown, err := discoveredGroupWithdrawalWorker(t, j, loss).AdvanceSourcePassPage(f.ctx, request)
			if fault.seen.Load() {
				if !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || unknown.Completion.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("a lost child acknowledgement did not retain the held page", err)
				}
				reads := 0
				pool := pagedDiscoveredGroupTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
					if isPagedDiscoveredGroupInventoryRead(query) {
						reads++
					}
				})
				result, err := discoveredGroupWithdrawalWorker(t, j, pool).AdvanceSourcePassPage(f.ctx, request)
				if err != nil || result.Completion.Outcome != identity.CommitOutcomeCommitted || reads != 0 {
					t.Fatal("a fresh worker did not recover the exact held page before inventory reads", err, reads)
				}
				recovered = true
			} else if err != nil {
				t.Fatal("advance the selected pass", frontier.Phase, err)
			}
		} else if _, err := discoveredGroupWithdrawalWorker(t, j, f.pool).AdvanceSourcePassPage(f.ctx, request); err != nil {
			t.Fatal("advance the selected pass", frontier.Phase, err)
		}
		if retained {
			after, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
			if err != nil {
				t.Fatal(err)
			}
			if after.AppliedCount != current.AppliedCount {
				applied = append(applied, after.AppliedCount-current.AppliedCount)
			}
		}
	}
	if !retained {
		t.Fatal("selected pass bypassed the retained-parent phase")
	}
	if tc.lateActive {
		t.Fatal("the child committed although its User was reactivated inside its Work")
	}
	if tc.lost != "" && !recovered {
		t.Fatal("the lost acknowledgement was never injected")
	}
	// Every withdrawal of the pass is a child of one retained page.
	if want := owned; want == 0 && len(applied) != 0 || want != 0 && (len(applied) != 1 || applied[0] != want) {
		t.Fatal("the retained withdrawals did not commit as children of one page", applied, want)
	}
	for _, target := range targets {
		var member bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='active' FROM organization.memberships WHERE user_id=$1`, target).Scan(&member); err != nil || !member {
			t.Fatal("the fixture did not preserve the organization member", err)
		}
		var grants, active int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER (WHERE active) FROM organization.directory_team_grants
 WHERE user_id=$1 AND connection_id<>$2 AND group_id NOT LIKE '!legacy-page-%'`, target, preservingConnection).Scan(&grants, &active); err != nil || grants == 0 || active != 0 {
			t.Fatal("the deprovisioned User kept this connection's team grant", grants, active, err)
		}
		if n := directorySourcePassOwnedRoles(t, j, target); n != 0 {
			t.Fatal("the deprovisioned User kept this connection's team role", n)
		}
	}
	if got := directorySourcePassRetainedGrantState(t, j, targets); got != before {
		t.Fatal("the pass changed a grant other than the deprovisioned Users' own contributions", before, got)
	}
	finished, err := discoveredGroupWithdrawalWorker(t, j, f.pool).FinishSourcePass(f.ctx, j.generation.ID, j.generation.Provider)
	if err != nil || finished.Generation.State != ssopg.DirectorySyncFinished {
		t.Fatal("exhausted selected pass could not finish", err)
	}
}

// deprovisionListedGroupMember deactivates or deletes the target User through
// public SCIM. Unlike withdrawDiscoveredGroupMember, the Group keeps its edge.
// The User stays an organization member, with a team grant and role, through
// another connection; only those synthetic rows are not produced by Work.
func deprovisionListedGroupMember(t *testing.T, j directoryMixedJourney, target string, deleted bool) {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	for _, table := range []string{"directory_membership_grants", "directory_team_grants", "directory_team_role_grants"} {
		filter := map[string]string{
			"directory_membership_grants": " AND active",
			"directory_team_grants":       " AND active AND group_id NOT LIKE '!legacy-page-%'",
			"directory_team_role_grants":  " AND group_id NOT LIKE '!legacy-page-%'",
		}[table]
		copied, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.`+table+`
 SELECT (jsonb_populate_record(NULL::organization.`+table+`, to_jsonb(g)||jsonb_build_object('connection_id',$2::text))).*
 FROM organization.`+table+` g WHERE user_id=$1 AND connection_id<>$2`+filter, target, preservingConnection)
		if err != nil {
			t.Fatal("preserve the member through another directory contribution", table, err)
		}
		// Each copy must exist, or the other-connection comparison tests nothing.
		// Only users[0] is listed by the role-bearing Group.
		var roles int64
		if target == j.users[0] {
			roles = 1
		}
		want := map[string]bool{
			"directory_membership_grants": copied.RowsAffected() == 1,
			"directory_team_grants":       copied.RowsAffected() >= 1,
			"directory_team_role_grants":  copied.RowsAffected() == roles,
		}[table]
		if !want {
			t.Fatal("the other connection's preserved contribution was not created", table, copied.RowsAffected())
		}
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

// emptyDirectoryRoleGroup removes the role-bearing Group's only member edge
// while that User stays active at the source.
func emptyDirectoryRoleGroup(t *testing.T, j directoryMixedJourney) {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	current, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: j.groups[1]})
	if err != nil || current.Status != 200 {
		t.Fatal(err)
	}
	response, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: j.groups[1], IfMatch: current.ETag,
		IdempotencyKey: "retained-role-absent-edge", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Mixed explicit role","members":[]}`)})
	if err != nil || response.Status != 200 {
		t.Fatal("remove only the role-bearing Group's edge", err)
	}
}

// directorySourcePassOwnedGrants counts this connection's active, non-legacy
// team grants of the targets: the withdrawals the pass must commit.
func directorySourcePassOwnedGrants(t *testing.T, j directoryMixedJourney, targets []string) uint64 {
	t.Helper()
	f := j.fixture.provider.f
	var n uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.directory_team_grants
 WHERE user_id=ANY($1) AND connection_id<>$2 AND group_id NOT LIKE '!legacy-page-%' AND active`, targets, preservingConnection).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func directorySourcePassOwnedRoles(t *testing.T, j directoryMixedJourney, user string) int {
	t.Helper()
	f := j.fixture.provider.f
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.directory_team_role_grants WHERE user_id=$1 AND connection_id<>$2`,
		user, preservingConnection).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Every team and role grant except the deprovisioned Users' own contributions
// of this connection, which the pass must withdraw. Another connection's grant
// and role for the same User are compared.
func directorySourcePassRetainedGrantState(t *testing.T, j directoryMixedJourney, targets []string) string {
	t.Helper()
	f := j.fixture.provider.f
	if targets == nil {
		targets = []string{}
	}
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'teams',(SELECT jsonb_agg(jsonb_build_array(connection_id,group_id,team_id,user_id,active) ORDER BY connection_id,group_id,user_id) FROM organization.directory_team_grants
  WHERE NOT (user_id=ANY($1) AND connection_id<>$2 AND group_id NOT LIKE '!legacy-page-%')),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY connection_id,group_id,user_id) FROM organization.directory_team_role_grants r
  WHERE NOT (user_id=ANY($1) AND connection_id<>$2)),
 'local_teams',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id,user_id) FROM organization.team_memberships m))::text`, targets, preservingConnection).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// reactivateInsideChildWork sets the targets active at the source from inside
// the withdrawal child's own transaction: its grant update and role delete
// follow the Apply fence and precede the final fence. The update skips go-scim's
// source-epoch trigger, which would otherwise deny the child through the source
// fence; only the committed inactive-User selector can then deny it.
func reactivateInsideChildWork(t *testing.T, j directoryMixedJourney, targets []string) {
	t.Helper()
	f := j.fixture.provider.f
	for _, sql := range []string{
		`CREATE TABLE public.directory_late_active_targets(resource_id text PRIMARY KEY)`,
		`CREATE FUNCTION public.directory_late_active() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET session_replication_role=replica AS $$
BEGIN
 UPDATE scim.users SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{Attributes,active}','true')::text,'UTF8')
 WHERE resource_id IN (SELECT resource_id FROM public.directory_late_active_targets) AND deleted_at IS NULL;
 RETURN NULL;
END $$`,
		`CREATE TRIGGER directory_late_active_grants AFTER UPDATE ON organization.directory_team_grants FOR EACH STATEMENT EXECUTE FUNCTION public.directory_late_active()`,
		`CREATE TRIGGER directory_late_active_roles AFTER DELETE ON organization.directory_team_role_grants FOR EACH STATEMENT EXECUTE FUNCTION public.directory_late_active()`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err != nil {
			t.Fatal("install the in-Work reactivation", err)
		}
	}
	for _, target := range targets {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO public.directory_late_active_targets VALUES($1)`, target); err != nil {
			t.Fatal(err)
		}
	}
}
