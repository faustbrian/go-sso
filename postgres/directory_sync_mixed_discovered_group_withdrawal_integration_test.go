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
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func newDiscoveredGroupWithdrawalJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	j := newDirectoryMixedJourney(t,
		organizationpg.ProviderRoleGrantMigrationSource{Version: 692},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 693},
		ssopg.ProviderRoleSourceMigrationSource{Version: 694},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 695, ValidationVersion: 696},
		organizationpg.DirectoryTeamMemberMigrationSource{Version: 698})
	installRetainedMixedCustody(t, j)
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor &&
			d.Request.Tenant == authorization.TenantID(j.fixture.scope.TenantID) &&
			(d.Request.Action == "identity.sso.directory-sync-apply-mixed" || d.Request.Action == retainedMemberInspectionAction ||
				d.Request.Action == authorization.Action(sso.DirectoryTeamMembershipOperation().OperationID) ||
				d.Request.Action == authorization.Action(sso.DirectoryUserAdmissionOperation().OperationID))
	})
	j.config.Authorization = policy
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
	// The ordinary contribution is admitted by real User/User/Group Work. The
	// separate role Group stays unselected and cannot lend removal authority.
	r := j.request
	r.Deltas = r.Deltas[:3]
	worker := discoveredGroupWithdrawalWorker(t, j, j.fixture.provider.f.pool)
	result, err := worker.ApplyGeneration(j.fixture.provider.f.ctx, r)
	if err != nil || len(result.ChildOutcomes) != 3 || result.ChildOutcomes[2].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the ordinary attributed contribution", err)
	}
	j.generation, err = j.fixture.sync.Status(j.fixture.provider.f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	x, f := j.fixture, j.fixture.provider.f
	second, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer, ContentType: "application/scim+json", IdempotencyKey: "discovered-group-independent-source",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent source","members":[{"type":"User","value":"` + j.users[1] + `"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	siblingID := directoryFixtureSCIMID(t, second, 201)
	c := x.workerConfig(t)
	c.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider, ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: siblingID, TeamID: directoryTestTeam}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: j.users[1], UserID: identity.UserID(j.users[1])}}})
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := x.sync.WithGroupEdges(c)
	if err != nil {
		t.Fatal(err)
	}
	sibling, err = sibling.WithMemberSourceProvenance()
	if err != nil {
		t.Fatal(err)
	}
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandID(t), siblingID, j.users[1], sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	batch := x.batch(t, j.generation, sso.DirectoryMembershipAdd)
	batch.Deltas = []sso.DirectoryDelta{delta}
	if result, err := sibling.Apply(f.ctx, j.generation.ID, batch); err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish an independent ordinary Group grant", err)
	}
	j.generation, err = j.fixture.sync.Status(j.fixture.provider.f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func discoveredGroupWithdrawalWorker(t *testing.T, j directoryMixedJourney, pool *database.Pool) *ssopg.DirectoryMixedSyncService {
	t.Helper()
	p := j.fixture.provider
	worker, err := ssopg.NewRetainedDirectoryMixedSyncService(pool, j.scope, j.config, p.config.Envelope, p.config.KeyReference)
	if err != nil {
		t.Fatal(err)
	}
	worker, err = worker.WithMemberSourceProvenance()
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func withdrawDiscoveredGroupMember(t *testing.T, j directoryMixedJourney) {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	current, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: j.groups[0]})
	if err != nil || current.Status != 200 {
		t.Fatal(err)
	}
	response, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: j.groups[0], IfMatch: current.ETag,
		IdempotencyKey: "discovered-group-withdrawal", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Mixed ordinary team","members":[]}`)})
	if err != nil || response.Status != 200 {
		t.Fatal("withdraw only the exact live Group member", err)
	}
}

func TestNativeDirectoryMixedDiscoveredGroupWithdrawalScopesEffectAndRecoversOriginal(t *testing.T) {
	j := newDiscoveredGroupWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	worker := discoveredGroupWithdrawalWorker(t, j, f.pool)
	before := retainedMemberInventorySnapshot(t, x)
	if got, err := worker.ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 128); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("a present member authorized withdrawal", err)
	}
	withdrawDiscoveredGroupMember(t, j)
	before = retainedMemberInventorySnapshot(t, x)
	if got, err := worker.ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 1); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("over-budget inventory admitted a prefix", err)
	}
	membership := captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[1]).attribution
	other := captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[0]).attribution
	preserved := discoveredGroupWithdrawalPreservedState(t, j)
	// Lose the adoption acknowledgment first: no child can run before its
	// immutable original has reached the existing custody owner.
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	got, err := discoveredGroupWithdrawalWorker(t, j, pool).ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 128)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) {
		t.Fatal("adoption interruption did not retain the exact Group original", err)
	}
	digest := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
	loss, childFault := providerLossPool(t, f, "UPDATE organization.directory_team_grants")
	uncertain, err := discoveredGroupWithdrawalWorker(t, j, loss).ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 1)
	if !childFault.seen.Load() || !childFault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(uncertain.ChildOutcomes) != 1 ||
		uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown || uncertain.Checkpoint != ([32]byte{}) ||
		retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != digest {
		t.Fatal("lost Group acknowledgment replaced or settled the original", err)
	}
	// Limit 1 cannot cover the two retained parents. Recovery must bypass
	// selection and return this exact command.
	result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		result.ChildOutcomes[0].Binding != uncertain.ChildOutcomes[0].Binding || result.Checkpoint == ([32]byte{}) {
		t.Fatal("fresh owner did not recover the original Group child", err)
	}
	if captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[1]).attribution != membership ||
		captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[0]).attribution != other || discoveredGroupWithdrawalPreservedState(t, j) != preserved {
		t.Fatal("Group withdrawal changed organization membership or another User")
	}
	var active bool
	var version, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.active,g.version::int,
 (SELECT count(*) FROM identity.commands WHERE purpose=$2),
 (SELECT count(*) FROM audit.records WHERE action=$2),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1')
 FROM organization.directory_team_grants g WHERE group_id=$1`, j.groups[0], sso.DirectoryTeamMembershipOperation().OperationID).Scan(&active, &version, &commands, &audits, &events); err != nil || active || version != 2 || commands != 3 || audits != 3 || events != 3 {
		t.Fatal("the single withdrawal was omitted or repeated", err)
	}
}

func discoveredGroupWithdrawalPreservedState(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	f := j.fixture.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'other_sources',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,user_id) FROM organization.directory_team_grants g WHERE group_id<>$1),
 'other_provenance',(SELECT jsonb_agg(to_jsonb(s) ORDER BY group_id,user_id) FROM organization.directory_team_member_sources s WHERE group_id<>$1),
 'local_teams',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id,user_id) FROM organization.team_memberships m),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY organization_id,user_id) FROM organization.memberships m),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY group_id,user_id) FROM organization.directory_team_role_grants r),
 'users',(SELECT jsonb_agg(jsonb_build_array(user_id,status,version) ORDER BY user_id) FROM identity.users))::text`, j.groups[0]).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestNativeDirectoryMixedDiscoveredGroupWithdrawalRequiresCurrentEnumerationAndAttribution(t *testing.T) {
	for _, variant := range []string{"inspection-denied", "legacy-parent", "inactive-user", "stale-source", "mapping-mismatch"} {
		t.Run(variant, func(t *testing.T) {
			j := newDiscoveredGroupWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			withdrawDiscoveredGroupMember(t, j)
			switch variant {
			case "inspection-denied":
				original := j.config.ApplyAuthorization
				j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
					if d.Request.Action == retainedMemberInspectionAction {
						return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
					}
					return original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
				})
			case "legacy-parent":
				if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.directory_team_member_sources`); err != nil {
					t.Fatal(err)
				}
			case "inactive-user":
				setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[1], j.revisions[1], false)
			case "stale-source":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_member_sources SET connection_version=connection_version+1`); err != nil {
					t.Fatal(err)
				}
			case "mapping-mismatch":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_member_sources SET member_resource_id=$1 WHERE group_id=$2`, j.users[0], j.groups[0]); err != nil {
					t.Fatal(err)
				}
			}
			before := retainedMemberInventorySnapshot(t, x)
			got, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 128)
			if err == nil || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
				t.Fatal("unproven current authority changed the directory", err)
			}
		})
	}
}

func TestNativeDirectoryMixedDiscoveredGroupWithdrawalKeepsUnstartedOriginalAndCancellation(t *testing.T) {
	for _, variant := range []string{"changed-edge", "cancel"} {
		t.Run(variant, func(t *testing.T) {
			j := newDiscoveredGroupWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			withdrawDiscoveredGroupMember(t, j)
			pool, fault := providerLossPool(t, f, "pending_original=$11")
			if result, err := discoveredGroupWithdrawalWorker(t, j, pool).ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 128); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
				t.Fatal("interrupt the authentic unstarted Group adoption", err)
			}
			original := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
			switch variant {
			case "changed-edge":
				current, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: j.groups[0]})
				if err != nil {
					t.Fatal(err)
				}
				response, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: j.groups[0], IfMatch: current.ETag,
					IdempotencyKey: "discovered-group-edge-returned", ContentType: "application/scim+json",
					Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Mixed ordinary team","members":[{"type":"User","value":"` + j.users[1] + `"}]}`)})
				if err != nil || response.Status != 200 {
					t.Fatal(err)
				}
			case "cancel":
				current, err := x.sync.Status(f.ctx, j.generation.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x.sync.CancelExact(f.ctx, current.ID, current.Version); err != nil {
					t.Fatal(err)
				}
			}
			before := discoveredGroupWithdrawalPreservedState(t, j)
			result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 1)
			if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || discoveredGroupWithdrawalPreservedState(t, j) != before {
				t.Fatal("changed or canceled original started a different effect", err)
			}
			var active, empty bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT active FROM organization.directory_team_grants WHERE group_id=$1),
 pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$2`, j.groups[0], string(j.generation.ID)).Scan(&active, &empty); err != nil || !active {
				t.Fatal("unstarted original withdrew the contribution", err)
			}
			if variant == "changed-edge" {
				if empty || retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != original {
					t.Fatal("changed edge discarded or replaced original custody")
				}
			} else if !empty {
				t.Fatal("authenticated unstarted cancellation retained closed custody")
			}
		})
	}
}
