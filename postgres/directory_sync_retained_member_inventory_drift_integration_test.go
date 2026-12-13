//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

const retainedMemberInspectionAction = "identity.sso.directory-sync-inspect-retained-member-inventory-drift"

func newRetainedMemberInventoryFixture(t *testing.T) directoryGroupApplyFixture {
	t.Helper()
	// Install the real SSO source trigger BEFORE the fixture's native Enable.
	// That authoritative transition creates the projection; no row or source
	// authority is seeded by a test helper. The shared generation is 699 last.
	x := newDirectoryGroupApplyFixture(t,
		organizationpg.DynamicRoleMigrationSource{Version: 687},
		organizationpg.TeamRoleBindingMigrationSource{Version: 688},
		organizationpg.DirectoryTeamRoleMigrationSource{Version: 689},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 690},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 691},
		ssopg.ProviderRoleSourceMigrationSource{Version: 692},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 693, ValidationVersion: 694},
		organizationpg.DirectoryTeamMemberMigrationSource{Version: 698})
	directoryGroupInventoryActiveUser(t, x)
	return x
}

func retainedMemberInventoryPolicy(x directoryGroupApplyFixture, action string) directoryGroupPolicy {
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(x.scope.TenantID) && d.Request.Subject.Kind == authorization.SubjectServiceAccount &&
			d.Request.Subject.ID == directoryTestActor && d.Request.Action == authorization.Action(action) && d.Request.Resource.Type == "sso.directory-generation"
	})
	return func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	}
}

func retainedMemberInventoryInspector(t *testing.T, x directoryGroupApplyFixture, c ssopg.DirectorySyncGroupEdgesConfig) *ssopg.DirectoryGroupSyncService {
	t.Helper()
	c.ApplyAuthorization = retainedMemberInventoryPolicy(x, retainedMemberInspectionAction)
	inspector, err := x.sync.WithGroupEdges(c)
	if err != nil {
		t.Fatal(err)
	}
	return inspector
}

func retainedMemberInventoryRequest(g ssopg.DirectorySyncGeneration) ssopg.DirectoryRetainedMemberInventoryDriftRequest {
	return ssopg.DirectoryRetainedMemberInventoryDriftRequest{GenerationID: g.ID, ProviderID: g.Provider, MappingVersion: g.MappingVersion, PredecessorCheckpoint: g.Checkpoint, Limit: 128}
}

func retainedMemberInventoryGrant(t *testing.T, x directoryGroupApplyFixture, attributed bool) ssopg.DirectorySyncGeneration {
	t.Helper()
	g := x.start(t)
	worker := x.worker(t, x.sync)
	if attributed {
		var err error
		worker, err = worker.WithMemberSourceProvenance()
		if err != nil {
			t.Fatal(err)
		}
	}
	result, err := worker.Apply(x.provider.f.ctx, g.ID, x.batch(t, g, sso.DirectoryMembershipAdd))
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary native member writer did not establish retained proof", err)
	}
	current, err := x.sync.Status(x.provider.f.ctx, g.ID)
	if err != nil || current.Checkpoint != result.Checkpoint {
		t.Fatal(err)
	}
	return current
}

func retainedMemberInventorySnapshot(t *testing.T, x directoryGroupApplyFixture) string {
	t.Helper()
	var snapshot string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,team_id,user_id) FROM organization.directory_team_grants g),
 'member_sources',(SELECT jsonb_agg(to_jsonb(m) ORDER BY group_id,team_id,user_id) FROM organization.directory_team_member_sources m),
 'role_grants',(SELECT jsonb_agg(to_jsonb(r) ORDER BY group_id,team_id,user_id) FROM organization.directory_team_role_grants r),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'local_teams',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,team_id,user_id) FROM organization.team_memberships m),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'provider_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'provider_sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY generation_id) FROM sso_providers.directory_sync_generations g),
 'commands',(SELECT count(*) FROM identity.commands),'audits',(SELECT count(*) FROM audit.records),'outbox',(SELECT count(*) FROM outbox_messages))::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestNativeRetainedMemberInventoryDiscoversExactWriterAndExplicitWithdrawalWithoutMutation(t *testing.T) {
	x := newRetainedMemberInventoryFixture(t)
	g := retainedMemberInventoryGrant(t, x, true)
	f := x.provider.f
	inspector := retainedMemberInventoryInspector(t, x, x.workerConfig(t))
	request := retainedMemberInventoryRequest(g)
	for _, withdrawn := range []bool{false, true} {
		if withdrawn {
			x.withdrawSourceMember(t)
		}
		before := retainedMemberInventorySnapshot(t, x)
		got, err := inspector.ObserveRetainedMemberInventoryDrift(f.ctx, request)
		if err != nil || !got.Complete || len(got.Memberships) != 1 {
			t.Fatal("unknown-ID exact retained membership preview", err)
		}
		entry := got.Memberships[0]
		wantKind, wantSource := scimorganization.DirectoryMembershipDriftInSync, scimpostgres.DirectoryGroupEdgePresent
		if withdrawn {
			wantKind, wantSource = scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant, scimpostgres.DirectoryGroupEdgeAbsent
		}
		if string(entry.Retained.Source.MemberResourceID) != x.userID || string(entry.Retained.Parent.Scope.GroupID) != x.groupID || entry.Retained.Parent.Scope.UserID != identity.UserID(x.userID) ||
			!entry.Retained.Parent.Active || entry.Retained.Parent.Version != 1 || entry.Retained.Source.ProviderVersion != g.ProviderVersion || entry.Retained.Source.MappingVersion != g.MappingVersion || entry.Retained.Source.ConnectionVersion != 1 ||
			entry.User.State != scimpostgres.DirectoryMembershipUserActive || entry.Source != wantSource || entry.Drift.Kind != wantKind || !entry.Drift.LocalGrant {
			t.Fatal("wrong source proof or independent local grant classification", err)
		}
		if retainedMemberInventorySnapshot(t, x) != before {
			t.Fatal("preview changed a grant, membership, role, checkpoint or protected effect")
		}
	}
}

func TestNativeRetainedMemberInventoryRequiresDistinctPermissionAndRejectsLegacyOrMappingDrift(t *testing.T) {
	for _, tc := range []struct {
		name   string
		legacy bool
	}{{name: "mapping mismatch"}, {name: "legacy provenance", legacy: true}} {
		t.Run(tc.name, func(t *testing.T) {
			legacy := tc.legacy
			x := newRetainedMemberInventoryFixture(t)
			g := retainedMemberInventoryGrant(t, x, !legacy)
			f := x.provider.f
			before := retainedMemberInventorySnapshot(t, x)
			for _, action := range []string{"identity.sso.directory-sync-apply", "identity.sso.directory-sync-inspect-drift", "identity.sso.directory-sync-inspect-group-inventory-drift", "identity.sso.directory-sync-inspect-retained-role-inventory-drift"} {
				config := x.workerConfig(t)
				config.ApplyAuthorization = retainedMemberInventoryPolicy(x, action)
				ordinary, err := x.sync.WithGroupEdges(config)
				if err != nil {
					t.Fatal(err)
				}
				got, err := ordinary.ObserveRetainedMemberInventoryDrift(f.ctx, retainedMemberInventoryRequest(g))
				if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(got, ssopg.DirectoryRetainedMemberInventoryDrift{}) {
					t.Fatal("another profile's permission enumerated retained membership", action, err)
				}
			}
			config := x.workerConfig(t)
			if !legacy {
				var err error
				config.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
					TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
					Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}},
					Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: "owner"}},
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := retainedMemberInventoryInspector(t, x, config).ObserveRetainedMemberInventoryDrift(f.ctx, retainedMemberInventoryRequest(g))
			if err != nil || !got.Complete || len(got.Memberships) != 1 || got.Memberships[0].Source != scimpostgres.DirectoryGroupEdgeUnproven ||
				got.Memberships[0].Drift != (scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}) {
				t.Fatal("legacy or changed immutable mapping gained attribution", err)
			}
			if retainedMemberInventorySnapshot(t, x) != before {
				t.Fatal("denied/unproven preview changed protected state")
			}
		})
	}
}

func TestNativeRetainedMemberInventoryCompleteEmptyAndOverflowHaveNoRemovalAuthority(t *testing.T) {
	x := newRetainedMemberInventoryFixture(t)
	f := x.provider.f
	g := x.start(t)
	inspector := retainedMemberInventoryInspector(t, x, x.workerConfig(t))
	before := retainedMemberInventorySnapshot(t, x)
	empty, err := inspector.ObserveRetainedMemberInventoryDrift(f.ctx, retainedMemberInventoryRequest(g))
	if err != nil || !empty.Complete || len(empty.Memberships) != 0 || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("complete empty source changed state or supplied a candidate", err)
	}
	// Use two genuine mapped Group writes, never seed parent/source authority.
	created, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer, ContentType: "application/scim+json", IdempotencyKey: "retained-member-second-group",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Second retained member group","members":[{"type":"User","value":"` + x.userID + `"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	second := directoryFixtureSCIMID(t, created, 201)
	config := x.workerConfig(t)
	config.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}, {GroupID: second, TeamID: directoryTestTeam}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: identity.UserID(x.userID)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := x.sync.WithGroupEdges(config)
	if err != nil {
		t.Fatal(err)
	}
	worker, err = worker.WithMemberSourceProvenance()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{x.groupID, second} {
		delta, err := sso.NewDirectoryGroupMembershipDelta(commandID(t), group, x.userID, sso.DirectoryMembershipAdd)
		if err != nil {
			t.Fatal(err)
		}
		batch := x.batch(t, g, sso.DirectoryMembershipAdd)
		batch.Deltas = []sso.DirectoryDelta{delta}
		if result, err := worker.Apply(f.ctx, g.ID, batch); err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("establish real bounded sibling parent", err)
		}
		g, err = x.sync.Status(f.ctx, g.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	before = retainedMemberInventorySnapshot(t, x)
	request := retainedMemberInventoryRequest(g)
	request.Limit = 1
	got, err := retainedMemberInventoryInspector(t, x, config).ObserveRetainedMemberInventoryDrift(f.ctx, request)
	if err != nil || got.Complete || got.Memberships != nil || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("overflow disclosed a prefix or changed siblings", err)
	}
}

func TestNativeRetainedMemberInventoryRejectsChangedSourceAndOriginalAuthority(t *testing.T) {
	for _, change := range []string{"source during second local read", "provider", "generation", "actor epoch"} {
		t.Run(change, func(t *testing.T) {
			x := newRetainedMemberInventoryFixture(t)
			g := retainedMemberInventoryGrant(t, x, true)
			f := x.provider.f
			config := x.workerConfig(t)
			config.ApplyAuthorization = retainedMemberInventoryPolicy(x, retainedMemberInspectionAction)
			reads, changed := 0, false
			var after, mutationError string
			tracer := directoryRetainedRoleInventoryTrace{read: func(ctx context.Context, q pgx.TraceQueryStartData) {
				if changed || !strings.HasPrefix(q.SQL, "SELECT\n EXISTS(SELECT 1 FROM organization.team_memberships local ") || strings.Contains(q.SQL, "directory_team_role_grants") {
					return
				}
				reads++
				if change == "source during second local read" && reads != 2 || change != "source during second local read" && reads != 1 {
					return
				}
				var err error
				switch change {
				case "source during second local read":
					_, err = x.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: x.groupID, IfMatch: x.groupETag, IdempotencyKey: "retained-member-source-fence", ContentType: "application/scim+json",
						Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Withdrawn during preview","members":[]}`)})
				case "provider":
					_, err = f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET metadata_version=metadata_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID)
				case "generation":
					_, err = f.pool.Raw().Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1 WHERE generation_id=$1`, string(g.ID))
				case "actor epoch":
					_, err = f.pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id=$3`, string(x.scope.TenantID), directoryTestAuthority, directoryTestActor)
				}
				if err != nil {
					mutationError = err.Error()
				}
				changed = err == nil
				after = retainedMemberInventorySnapshot(t, x)
			}}
			inspector := directoryGroupInventoryTracedInspector(t, x, config, tracer)
			got, err := inspector.ObserveRetainedMemberInventoryDrift(f.ctx, retainedMemberInventoryRequest(g))
			if !changed || mutationError != "" {
				t.Fatal("exact native owner was not changed during preview", mutationError)
			}
			if err == nil || !reflect.DeepEqual(got, ssopg.DirectoryRetainedMemberInventoryDrift{}) {
				t.Fatal("changed source/provider/generation/actor disclosed a preview", err)
			}
			if retainedMemberInventorySnapshot(t, x) != after {
				t.Fatal("failed preview made effects beyond the independent fixture mutation")
			}
		})
	}
}
