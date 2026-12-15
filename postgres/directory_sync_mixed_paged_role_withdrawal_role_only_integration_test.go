//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func roleOnlyPagedWithdrawalWorker(t *testing.T, j directoryMixedJourney, pool *database.Pool) *ssopg.DirectoryMixedSyncService {
	t.Helper()
	p := j.fixture.provider
	worker, err := ssopg.NewRetainedDirectoryMixedSyncService(pool, j.scope, j.config, p.config.Envelope, p.config.KeyReference)
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func assertPagedWithdrawalRoleOnlySchema(t *testing.T, j directoryMixedJourney) {
	t.Helper()
	f := j.fixture.provider.f
	var rolePresent, memberAbsent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('organization.directory_team_role_grants') IS NOT NULL,
 to_regclass('organization.directory_team_member_sources') IS NULL`).Scan(&rolePresent, &memberAbsent); err != nil || !rolePresent || !memberAbsent {
		t.Fatal("paged Role fixture must retain role storage without ordinary member provenance history", err)
	}
}

func newRoleOnlyPagedWithdrawalJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	j := newDirectoryMixedJourney(t,
		organizationpg.ProviderRoleGrantMigrationSource{Version: 692},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 693},
		ssopg.ProviderRoleSourceMigrationSource{Version: 694},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 695, ValidationVersion: 696})
	installRetainedMixedCustody(t, j)
	assertPagedWithdrawalRoleOnlySchema(t, j)
	x, f := j.fixture, j.fixture.provider.f
	// SCIM created these canonical Users. Only their genuine native admissions
	// run here; no ordinary Group delta or provenance writer is selected.
	request := j.request
	request.Deltas = request.Deltas[:2]
	admitted, err := roleOnlyPagedWithdrawalWorker(t, j, f.pool).ApplyGeneration(f.ctx, request)
	if err != nil || len(admitted.ChildOutcomes) != 2 || admitted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || admitted.ChildOutcomes[1].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("admit the genuine canonical Users without an ordinary Group contribution", err)
	}
	j.generation, err = x.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	originalAuthorization := j.config.ApplyAuthorization
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		if d.Request.Action == discoveredRoleInventoryAction {
			return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision},
				ActorAuthorizationVersion: epoch, ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, nil
		}
		return originalAuthorization.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
	})
	second, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer, ContentType: "application/scim+json", IdempotencyKey: "role-only-paged-independent-source",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent role-only source","members":[{"type":"User","value":"` + j.users[0] + `"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	sibling := directoryFixtureSCIMID(t, second, 201)
	members := []scimorganization.DirectoryMemberUserMapping{{MemberID: j.users[0], UserID: identity.UserID(j.users[0])}}
	users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider, ConnectionID: x.scope.ConnectionID,
		MappingVersion: 1, Members: members, AllowWithdrawal: true})
	if err != nil {
		t.Fatal(err)
	}
	j.roleMapping, err = scimorganization.NewDirectoryRoleMapper(scimorganization.DirectoryRoleMappingConfig{
		Directory: scimorganization.DirectoryMappingConfig{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider,
			ConnectionID: x.scope.ConnectionID, MappingVersion: 1, Members: members,
			Groups: []scimorganization.DirectoryGroupTeamMapping{{GroupID: j.groups[1], TeamID: directoryTestTeam}, {GroupID: sibling, TeamID: directoryTestTeam}}},
		Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: j.groups[1], TeamID: directoryTestTeam, RoleID: "directory-reader"}, {GroupID: sibling, TeamID: directoryTestTeam, RoleID: "directory-reader"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	j.config.Mapping, err = scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{Users: users, Roles: j.roleMapping})
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{j.groups[1], sibling} {
		delta, err := sso.NewDirectoryGroupMembershipDelta(commandID(t), group, j.users[0], sso.DirectoryMembershipAdd)
		if err != nil {
			t.Fatal(err)
		}
		result, err := roleOnlyPagedWithdrawalWorker(t, j, f.pool).ApplyGeneration(f.ctx, ssopg.DirectoryMixedApplyRequest{
			GenerationID: j.generation.ID, ProviderID: j.generation.Provider, MappingVersion: 1,
			PredecessorCheckpoint: j.generation.Checkpoint, Deltas: []sso.DirectoryDelta{delta}})
		if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("admit each genuine role contribution without member provenance history", err)
		}
		j.generation, err = x.sync.Status(f.ctx, j.generation.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	view, err := f.service.GetDynamicRole(f.ctx, organization.DynamicRoleReadRequest{Authentication: f.auth(directoryTestTenant, "owner"), OrganizationID: x.scope.OrganizationID,
		RoleID: "directory-reader", TargetTeamID: directoryTestTeam, CorrelationID: "role-only-paged-local-member"})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := f.service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: f.auth(directoryTestTenant, "owner"),
		CommandID: commandID(t), OrganizationID: x.scope.OrganizationID, OrganizationVersion: view.Organization.Version,
		TeamID: directoryTestTeam, TeamVersion: view.Team.Version, UserID: identity.UserID(j.users[0]), OrganizationMemberVersion: 1,
		CorrelationID: "role-only-paged-local-member"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish an independent local team membership", err)
	}
	if sibling > j.groups[1] {
		j.groups[1] = sibling
	}
	assertPagedWithdrawalRoleOnlySchema(t, j)
	return j
}

func roleOnlyPagedWithdrawalState(t *testing.T, j directoryMixedJourney, preserved bool) string {
	t.Helper()
	f := j.fixture.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,user_id) FROM organization.directory_team_grants g WHERE NOT $2 OR group_id<>$1),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY group_id,user_id) FROM organization.directory_team_role_grants r WHERE NOT $2 OR group_id<>$1),
 'local',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id,user_id) FROM organization.team_memberships m),
 'memberships',(SELECT jsonb_agg(to_jsonb(m)-'authorization_version' ORDER BY organization_id,user_id) FROM organization.memberships m),
 'users',(SELECT jsonb_agg(jsonb_build_array(user_id,status,version) ORDER BY user_id) FROM identity.users),
 'scim_users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY resource_id) FROM scim.users u),
 'generation',CASE WHEN $2 THEN NULL ELSE (SELECT to_jsonb(g) FROM sso_providers.directory_sync_generations g WHERE generation_id=$3) END,
 'effects',CASE WHEN $2 THEN NULL ELSE jsonb_build_array((SELECT count(*) FROM identity.commands),(SELECT count(*) FROM audit.records),(SELECT count(*) FROM outbox_messages)) END)::text`,
		j.groups[1], preserved, string(j.generation.ID)).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestNativeDirectoryMixedPagedRoleWithdrawalKeepsRoleOnlySchemaAndRecoversOriginal(t *testing.T) {
	j := newRoleOnlyPagedWithdrawalJourney(t)
	f := j.fixture.provider.f
	setDiscoveredRoleEdge(t, j, false)
	before := roleOnlyPagedWithdrawalState(t, j, false)
	result, err := applyPagedDiscoveredRoleWithdrawal(t, roleOnlyPagedWithdrawalWorker(t, j, f.pool), f.ctx, j.generation.Provider, 1, 1)
	if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || roleOnlyPagedWithdrawalState(t, j, false) != before {
		t.Fatal("role-only paging could not leave the ineligible earlier parent unchanged without ordinary member storage", err)
	}
	preserved := roleOnlyPagedWithdrawalState(t, j, true)
	var eventsBefore int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1'`).Scan(&eventsBefore); err != nil {
		t.Fatal(err)
	}
	pool, adoption := providerLossPool(t, f, "pending_original=$11")
	result, err = applyPagedDiscoveredRoleWithdrawal(t, roleOnlyPagedWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 1, 2)
	if !adoption.seen.Load() || !adoption.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("role-only later-page candidate was not sealed before child Work", err)
	}
	original := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
	loss, child := providerLossPool(t, f, "DELETE FROM organization.directory_team_role_grants")
	uncertain, err := applyPagedDiscoveredRoleWithdrawal(t, roleOnlyPagedWithdrawalWorker(t, j, loss), f.ctx, j.generation.Provider, 1, 1)
	if !child.seen.Load() || !child.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(uncertain.ChildOutcomes) != 1 || uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown ||
		uncertain.Checkpoint != ([32]byte{}) || retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != original {
		t.Fatal("role-only recovery replaced or advanced the uncertain original", err)
	}
	pageReads := 0
	recoveryPool := pagedDiscoveredRoleTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
		if isPagedDiscoveredRoleInventoryRead(query) {
			pageReads++
		}
	})
	result, err = applyPagedDiscoveredRoleWithdrawal(t, roleOnlyPagedWithdrawalWorker(t, j, recoveryPool), f.ctx, j.generation.Provider, 1, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || result.ChildOutcomes[0].Binding != uncertain.ChildOutcomes[0].Binding ||
		result.Checkpoint == ([32]byte{}) || pageReads != 0 || roleOnlyPagedWithdrawalState(t, j, true) != preserved {
		t.Fatal("role-only original did not recover before page reads or changed an independent grant/User", err, pageReads)
	}
	var active, empty bool
	var roles, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT active FROM organization.directory_team_grants WHERE group_id=$1),
 (SELECT count(*) FROM organization.directory_team_role_grants WHERE group_id=$1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1'),
 pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$2`,
		j.groups[1], string(j.generation.ID)).Scan(&active, &roles, &events, &empty); err != nil || active || roles != 0 || events != eventsBefore+1 || !empty {
		t.Fatal("role-only withdrawal omitted or duplicated its exact effect or custody settlement", err)
	}
	assertPagedWithdrawalRoleOnlySchema(t, j)
	settled := roleOnlyPagedWithdrawalState(t, j, false)
	if repeated, err := applyPagedDiscoveredRoleWithdrawal(t, roleOnlyPagedWithdrawalWorker(t, j, f.pool), f.ctx, j.generation.Provider, 1, 2); !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		!reflect.DeepEqual(repeated, sso.DirectoryApplyResult{}) || roleOnlyPagedWithdrawalState(t, j, false) != settled {
		t.Fatal("settled role-only original was selected or counted again", err)
	}
}
