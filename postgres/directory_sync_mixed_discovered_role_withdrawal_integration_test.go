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
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

const discoveredRoleInventoryAction authorization.Action = "identity.sso.directory-sync-inspect-retained-role-inventory-drift"

type discoveredRoleWithdrawalConsumer interface {
	ApplyDiscoveredRoleWithdrawal(context.Context, sso.ProviderID, uint16) (sso.DirectoryApplyResult, error)
}

func TestNativeDirectoryMixedDiscoveredRoleWithdrawalRejectsUserDeactivatedAfterPreworkRead(t *testing.T) {
	j := newDiscoveredRoleWithdrawalJourney(t)
	f := j.fixture.provider.f
	setDiscoveredRoleEdge(t, j, false)
	preserved := discoveredRoleWithdrawalPreservedState(t, j)
	var target string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(to_jsonb(g),to_jsonb(r))::text
 FROM organization.directory_team_grants g JOIN organization.directory_team_role_grants r USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 WHERE g.group_id=$1`, j.groups[1]).Scan(&target); err != nil {
		t.Fatal(err)
	}
	changed := false
	trace := directoryBatchDriftProjectionTrace{read: func(_ context.Context, query pgx.TraceQueryStartData) {
		// Role Work's input read happens only after the discovered pre-work
		// SCIM User recheck. The earlier discovery reads use role attribution
		// (eight arguments), not this seven-key membership input.
		if changed || len(query.Args) != 7 || query.Args[4] != j.groups[1] {
			return
		}
		changed = true
		setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[0], j.revisions[0], false)
	}}
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database, config.ConnConfig.Tracer = f.database, trace
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128)
	if !changed || err == nil {
		t.Fatal("late inactive User authorized role withdrawal", err)
	}
	for _, child := range result.ChildOutcomes {
		if child.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("late inactive User committed a discovered role effect")
		}
	}
	var current string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(to_jsonb(g),to_jsonb(r))::text
 FROM organization.directory_team_grants g JOIN organization.directory_team_role_grants r USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 WHERE g.group_id=$1`, j.groups[1]).Scan(&current); err != nil || current != target || discoveredRoleWithdrawalPreservedState(t, j) != preserved {
		t.Fatal("failed active-User Work changed a source grant, role or independent membership", err)
	}
}

func applyDiscoveredRoleWithdrawal(t *testing.T, worker *ssopg.DirectoryMixedSyncService, ctx context.Context, provider sso.ProviderID, limit uint16) (sso.DirectoryApplyResult, error) {
	t.Helper()
	consumer, ok := any(worker).(discoveredRoleWithdrawalConsumer)
	if !ok {
		t.Fatal("native mixed consumer cannot discover a role withdrawal")
	}
	return consumer.ApplyDiscoveredRoleWithdrawal(ctx, provider, limit)
}

func newDiscoveredRoleWithdrawalJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	j := newDiscoveredGroupWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	original := j.config.ApplyAuthorization
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		if d.Request.Action == discoveredRoleInventoryAction {
			return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision},
				ActorAuthorizationVersion: epoch, ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, nil
		}
		return original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
	})
	second, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer, ContentType: "application/scim+json", IdempotencyKey: "discovered-role-independent-source",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent role source","members":[{"type":"User","value":"` + j.users[0] + `"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	sibling := directoryFixtureSCIMID(t, second, 201)
	users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider, ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: j.users[0], UserID: identity.UserID(j.users[0])}}, AllowWithdrawal: true})
	if err != nil {
		t.Fatal(err)
	}
	j.roleMapping, err = scimorganization.NewDirectoryRoleMapper(scimorganization.DirectoryRoleMappingConfig{
		Directory: scimorganization.DirectoryMappingConfig{
			TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider, ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
			Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: j.users[0], UserID: identity.UserID(j.users[0])}},
			Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: j.groups[1], TeamID: directoryTestTeam}, {GroupID: sibling, TeamID: directoryTestTeam}},
		}, Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: j.groups[1], TeamID: directoryTestTeam, RoleID: "directory-reader"}, {GroupID: sibling, TeamID: directoryTestTeam, RoleID: "directory-reader"}},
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
		request := ssopg.DirectoryMixedApplyRequest{GenerationID: j.generation.ID, ProviderID: j.generation.Provider, MappingVersion: 1,
			PredecessorCheckpoint: j.generation.Checkpoint, Deltas: []sso.DirectoryDelta{delta}}
		result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ApplyGeneration(f.ctx, request)
		if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("establish independently attributed native role source", err)
		}
		j.generation, err = x.sync.Status(f.ctx, j.generation.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	view, err := f.service.GetDynamicRole(f.ctx, organization.DynamicRoleReadRequest{Authentication: f.auth(directoryTestTenant, "owner"), OrganizationID: x.scope.OrganizationID,
		RoleID: "directory-reader", TargetTeamID: directoryTestTeam, CorrelationID: "discovered-role-local-member"})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := f.service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{
		Authentication: f.auth(directoryTestTenant, "owner"), CommandID: commandID(t), OrganizationID: x.scope.OrganizationID, OrganizationVersion: view.Organization.Version,
		TeamID: directoryTestTeam, TeamVersion: view.Team.Version, UserID: identity.UserID(j.users[0]), OrganizationMemberVersion: 1, CorrelationID: "discovered-role-local-member",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish independent local membership for the role's same User", err)
	}
	return j
}

func setDiscoveredRoleEdge(t *testing.T, j directoryMixedJourney, present bool) {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	current, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: j.groups[1]})
	if err != nil || current.Status != 200 {
		t.Fatal(err)
	}
	members, key := `[]`, "discovered-role-absent"
	if present {
		members, key = `[{"type":"User","value":"`+j.users[0]+`"}]`, "discovered-role-returned"
	}
	response, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: j.groups[1], IfMatch: current.ETag,
		IdempotencyKey: key, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Mixed explicit role","members":` + members + `}`)})
	if err != nil || response.Status != 200 {
		t.Fatal("change only the exact role-backed Group edge through SCIM", err)
	}
}

func discoveredRoleWithdrawalPreservedState(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	f := j.fixture.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'other_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,user_id) FROM organization.directory_team_grants g WHERE group_id<>$1),
 'other_roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY group_id,user_id) FROM organization.directory_team_role_grants r WHERE group_id<>$1),
 'member_sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY group_id,user_id) FROM organization.directory_team_member_sources s WHERE group_id<>$1),
 'local_memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id,user_id) FROM organization.team_memberships m),
 'memberships',(SELECT jsonb_agg(to_jsonb(m)-'authorization_version' ORDER BY organization_id,user_id) FROM organization.memberships m),
 'users',(SELECT jsonb_agg(jsonb_build_array(user_id,status,version) ORDER BY user_id) FROM identity.users))::text`, j.groups[1]).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestNativeDirectoryMixedDiscoveredRoleWithdrawalScopesEffectAndRecoversOriginal(t *testing.T) {
	for _, lostAcknowledgment := range []bool{false, true} {
		name := "direct"
		if lostAcknowledgment {
			name = "lost-acknowledgment"
		}
		t.Run(name, func(t *testing.T) {
			j := newDiscoveredRoleWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			worker := discoveredGroupWithdrawalWorker(t, j, f.pool)
			before := retainedMemberInventorySnapshot(t, x)
			if result, err := applyDiscoveredRoleWithdrawal(t, worker, f.ctx, j.generation.Provider, 128); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
				t.Fatal("present role edge authorized withdrawal", err)
			}
			setDiscoveredRoleEdge(t, j, false)
			before = retainedMemberInventorySnapshot(t, x)
			if result, err := applyDiscoveredRoleWithdrawal(t, worker, f.ctx, j.generation.Provider, 1); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
				t.Fatal("incomplete parent inventory authorized a prefix", err)
			}
			preserved := discoveredRoleWithdrawalPreservedState(t, j)
			var uncertain sso.DirectoryApplyResult
			if lostAcknowledgment {
				pool, fault := providerLossPool(t, f, "pending_original=$11")
				if result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
					t.Fatal("adoption acknowledgment was not lost before role work", err)
				}
				digest := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
				pool, fault = providerLossPool(t, f, "DELETE FROM organization.directory_team_role_grants")
				var err error
				uncertain, err = applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 1)
				if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(uncertain.ChildOutcomes) != 1 || uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown || uncertain.Checkpoint != ([32]byte{}) || retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != digest {
					t.Fatal("role acknowledgment loss discarded or replaced its original", err)
				}
			}
			fresh := discoveredGroupWithdrawalWorker(t, j, f.pool)
			var result sso.DirectoryApplyResult
			var err error
			if lostAcknowledgment {
				result, err = fresh.ResumeGeneration(f.ctx, j.generation.ID)
			} else {
				result, err = applyDiscoveredRoleWithdrawal(t, fresh, f.ctx, j.generation.Provider, 128)
			}
			if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || result.Checkpoint == ([32]byte{}) {
				t.Fatal("native consumer could not settle its one discovered role original", err)
			}
			if lostAcknowledgment && result.ChildOutcomes[0].Binding != uncertain.ChildOutcomes[0].Binding {
				t.Fatal("fresh reconstruction replaced the discovered command")
			}
			if discoveredRoleWithdrawalPreservedState(t, j) != preserved {
				t.Fatal("role withdrawal changed a sibling Group, other role, local membership or User")
			}
			var active, empty bool
			var roles int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT active FROM organization.directory_team_grants WHERE group_id=$1),
 (SELECT count(*) FROM organization.directory_team_role_grants WHERE group_id=$1),pending_original IS NULL AND pending_batch IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$2`, j.groups[1], string(j.generation.ID)).Scan(&active, &roles, &empty); err != nil || active || roles != 0 || !empty {
				t.Fatal("exact role contribution was not withdrawn and custody settled", err)
			}
			delta, err := sso.NewDirectoryGroupMembershipDelta(result.ChildOutcomes[0].Binding.CommandID, j.groups[1], j.users[0], sso.DirectoryMembershipRemove)
			if err != nil {
				t.Fatal(err)
			}
			batch := j.batch
			batch.PredecessorCheckpoint, batch.Deltas = j.generation.Checkpoint, []sso.DirectoryDelta{delta}
			if checkpoint, err := result.NextCheckpoint(batch); err != nil || checkpoint != result.Checkpoint {
				t.Fatal("role successor did not bind its exact original and predecessor", err)
			}
		})
	}
}

func TestNativeDirectoryMixedDiscoveredRoleWithdrawalPublicResumeRequiresInventoryPermission(t *testing.T) {
	j := newDiscoveredRoleWithdrawalJourney(t)
	f := j.fixture.provider.f
	setDiscoveredRoleEdge(t, j, false)
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	if result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("retain the tagged original before Work", err)
	}
	original := j.config.ApplyAuthorization
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		if d.Request.Action == discoveredRoleInventoryAction {
			return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
		}
		return original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
	})
	before := retainedMemberInventorySnapshot(t, j.fixture)
	result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ResumeGeneration(f.ctx, j.generation.ID)
	if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, j.fixture) != before {
		t.Fatal("public Resume bypassed active-only original inventory permission", err)
	}
}

func TestNativeDirectoryMixedDiscoveredRoleWithdrawalPublicResumeRetainsFirstAdmissionDeadline(t *testing.T) {
	j := newDiscoveredRoleWithdrawalJourney(t)
	f := j.fixture.provider.f
	setDiscoveredRoleEdge(t, j, false)
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	if result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("retain the tagged original before Work", err)
	}
	original := j.config.ApplyAuthorization
	var firstDeadline time.Time
	mixedCalls, nestedBounded := 0, false
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		evidence, err := original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
		if d.Request.Action != "identity.sso.directory-sync-apply-mixed" {
			return evidence, err
		}
		mixedCalls++
		if mixedCalls == 1 {
			firstDeadline = d.Request.Environment.Time.Add(500 * time.Millisecond)
			evidence.ValidUntil = firstDeadline
		} else {
			deadline, bounded := ctx.Deadline()
			nestedBounded = bounded && !deadline.After(firstDeadline)
		}
		return evidence, err
	})
	result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ResumeGeneration(f.ctx, j.generation.ID)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || mixedCalls < 2 || !nestedBounded {
		t.Fatal("nested tagged Apply renewed public Resume's first admission lifetime", mixedCalls, nestedBounded, err)
	}
}

func TestNativeDirectoryMixedDiscoveredRoleWithdrawalRequiresCurrentInventoryAuthorityAndAttribution(t *testing.T) {
	for _, variant := range []string{"inspection-denied", "inspection-expired", "inactive-user", "unknown-activity", "stale-source", "mapping-mismatch", "inactive-parent"} {
		t.Run(variant, func(t *testing.T) {
			j := newDiscoveredRoleWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			setDiscoveredRoleEdge(t, j, false)
			switch variant {
			case "inspection-denied":
				original := j.config.ApplyAuthorization
				j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
					if d.Request.Action == discoveredRoleInventoryAction {
						return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
					}
					return original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
				})
			case "inspection-expired":
				original := j.config.ApplyAuthorization
				j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
					evidence, err := original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
					if d.Request.Action == discoveredRoleInventoryAction {
						evidence.ValidUntil = d.Request.Environment.Time
					}
					return evidence, err
				})
			case "inactive-user":
				setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[0], j.revisions[0], false)
			case "unknown-activity":
				response, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserReplace, Credential: x.bearer, ResourceID: j.users[0], IfMatch: j.revisions[0],
					IdempotencyKey: "discovered-role-unknown-activity", ContentType: "application/scim+json",
					Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"MixedAdmission0"}`)})
				if err != nil || response.Status != 200 {
					t.Fatal("make User activity explicitly unknown without guessing absence", err)
				}
			case "stale-source":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_role_grants SET connection_version=connection_version+1 WHERE group_id=$1`, j.groups[1]); err != nil {
					t.Fatal(err)
				}
			case "mapping-mismatch":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_role_grants SET member_resource_id=$1 WHERE group_id=$2`, j.users[1], j.groups[1]); err != nil {
					t.Fatal(err)
				}
			case "inactive-parent":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET active=false WHERE group_id=$1`, j.groups[1]); err != nil {
					t.Fatal(err)
				}
			}
			before := retainedMemberInventorySnapshot(t, x)
			result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, f.pool), f.ctx, j.generation.Provider, 128)
			if err == nil || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
				t.Fatal("unproven current role attribution admitted an effect", err)
			}
		})
	}
}

func TestNativeDirectoryMixedDiscoveredRoleWithdrawalRetainsChangedOriginalAndClosesUnstartedCancellation(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "changed-edge"
		if cancel {
			name = "cancel"
		}
		t.Run(name, func(t *testing.T) {
			j := newDiscoveredRoleWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			setDiscoveredRoleEdge(t, j, false)
			pool, fault := providerLossPool(t, f, "pending_original=$11")
			if result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
				t.Fatal("interrupt the immutable role adoption before child Work", err)
			}
			digest := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
			if cancel {
				current, err := x.sync.Status(f.ctx, j.generation.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x.sync.CancelExact(f.ctx, current.ID, current.Version); err != nil {
					t.Fatal(err)
				}
			} else {
				setDiscoveredRoleEdge(t, j, true)
			}
			before := discoveredRoleWithdrawalPreservedState(t, j)
			result, err := applyDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, f.pool), f.ctx, j.generation.Provider, 1)
			if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || discoveredRoleWithdrawalPreservedState(t, j) != before {
				t.Fatal("changed or canceled adopted role started another effect", err)
			}
			var active, empty bool
			var roles int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT active FROM organization.directory_team_grants WHERE group_id=$1),
 (SELECT count(*) FROM organization.directory_team_role_grants WHERE group_id=$1),pending_original IS NULL AND pending_batch IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$2`, j.groups[1], string(j.generation.ID)).Scan(&active, &roles, &empty); err != nil || !active || roles != 1 {
				t.Fatal("unstarted original withdrew the attributed role", err)
			}
			if cancel {
				if !empty {
					t.Fatal("authenticated unstarted cancellation retained closed custody")
				}
			} else if empty || retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != digest {
				t.Fatal("a returned source edge replaced or discarded the held original")
			}
		})
	}
}
