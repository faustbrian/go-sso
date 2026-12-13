//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const directoryUserInventoryInspectionAction = "identity.sso.directory-sync-inspect-user-inventory-drift"

func directoryUserInventoryInspectionPolicy(x directoryGroupApplyFixture) directoryUserPolicy {
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(x.scope.TenantID) && d.Request.Subject.Kind == authorization.SubjectServiceAccount &&
			d.Request.Subject.ID == directoryTestActor && d.Request.Action == directoryUserInventoryInspectionAction && d.Request.Resource.Type == "sso.directory-generation"
	})
	return func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	}
}

func directoryUserInventoryInspector(t *testing.T, x directoryGroupApplyFixture, pool *database.Pool, policy directoryUserPolicy) *ssopg.DirectoryUserSyncService {
	t.Helper()
	provider := x.provider.config
	service, err := ssopg.NewDirectoryUserSyncService(pool, ssopg.DirectoryUserSyncConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ConnectionID: x.scope.ConnectionID,
		Clock: provider.Clock, MaximumDuration: provider.MaximumDuration, PolicyID: provider.PolicyID, PolicyVersion: provider.PolicyVersion, Coordinator: provider.Coordinator,
	}, ssopg.DirectorySyncUsersConfig{
		Source: x.groups, AuthorityNamespace: directoryTestAuthority, MaximumMembers: 50, MaximumPerUser: 10,
		// No known-target mapping or child-write permission is supplied.
		Authorization: directoryServicePolicy(func(authorization.DecisionContext) bool { return false }), ApplyAuthorization: policy,
	})
	if err != nil {
		t.Fatal("construct inventory-only inspection through the existing native User service", err)
	}
	return service
}

func directoryUserInventoryDriftRequest(generation ssopg.DirectorySyncGeneration) ssopg.DirectoryUserInventoryDriftRequest {
	return ssopg.DirectoryUserInventoryDriftRequest{GenerationID: generation.ID, ProviderID: generation.Provider, MappingVersion: generation.MappingVersion,
		PredecessorCheckpoint: generation.Checkpoint, Budget: scim.SnapshotBudget{Resources: 128, Bytes: scim.DefaultLimits().SnapshotBytes}}
}

func captureDirectoryUserInventoryDriftState(t *testing.T, x directoryGroupApplyFixture) string {
	t.Helper()
	var state string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT jsonb_build_object(
 'resources',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.users r),
 'memberships',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.memberships r),
 'grants',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_membership_grants r),
 'generations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM sso_providers.directory_sync_generations r),
 'organizations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.organizations r),
 'commands',(SELECT count(*) FROM identity.commands),
 'claims',(SELECT count(*) FROM identity.identity_command_id_claims),
 'audits',(SELECT count(*) FROM audit.records),
 'events',(SELECT count(*) FROM outbox_messages))::text`).Scan(&state); err != nil {
		t.Fatal("observe the complete native inventory, attribution and protected effect state", err)
	}
	return state
}

func TestNativeDirectoryUserInventoryDriftDiscoversUnknownUsersWithoutEffects(t *testing.T) {
	for _, mode := range []ssopg.DirectorySyncMode{ssopg.DirectorySyncApply, ssopg.DirectorySyncDryRun} {
		t.Run(string(mode), func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687})
			f := x.provider.f
			create := func(name string, active bool) scim.Response {
				t.Helper()
				body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + name + `"`
				if active {
					body += `,"active":true`
				}
				response, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: x.bearer, ContentType: "application/scim+json", Body: []byte(body + `}`)})
				if err != nil {
					t.Fatal("create unknown native User", err)
				}
				return response
			}
			active := create("InventoryUnknownActive", true)
			activeID := directoryFixtureSCIMID(t, active, 201)
			inactive := create("InventoryUnknownInactive", true)
			inactiveID := directoryFixtureSCIMID(t, inactive, 201)
			deleted := create("InventoryUnknownDeleted", true)
			deletedID := directoryFixtureSCIMID(t, deleted, 201)
			unproven := create("InventoryUnknownActivity", false)
			unprovenID := directoryFixtureSCIMID(t, unproven, 201)
			localResponse, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
			if err != nil {
				t.Fatal(err)
			}
			localResponse, err = x.native.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: localResponse.ETag,
				ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)})
			if err != nil {
				t.Fatal("retain the independent local member as an explicit active source User", err)
			}
			started, err := x.sync.Start(f.ctx, ssopg.DirectorySyncStartRequest{ProviderID: sso.ProviderID(x.scope.ProviderID), ProviderVersion: x.providerVersion,
				MappingVersion: 1, Mode: mode, Key: directoryGenerationKey(t, "directory-user-inventory")})
			if err != nil {
				t.Fatal("start the actual selected generation", err)
			}
			generation := started.Generation
			if mode == ssopg.DirectorySyncApply {
				worker, _ := directoryUserDriftWorkers(t, x, inactiveID)
				delta, err := sso.NewDirectoryUserAdmissionDelta(directoryUserDriftCommandID(t), inactiveID, string(inactive.ETag))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := worker.ApplyGeneration(f.ctx, directoryUserDriftRequest(generation, delta)); err != nil {
					t.Fatal("establish the exact native directory contribution before inactivity", err)
				}
				generation, err = x.sync.Status(f.ctx, generation.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			inactive, err = x.native.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: inactiveID, IfMatch: inactive.ETag,
				ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: x.bearer, ResourceID: deletedID, IfMatch: deleted.ETag}); err != nil {
				t.Fatal("retain the genuine User tombstone", err)
			}
			const canonicalLocal = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(x.scope.TenantID), canonicalLocal); err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id=$2 WHERE resource_id=$1`, activeID, canonicalLocal); err != nil {
				t.Fatal("retain a local identity distinct from its SCIM resource", err)
			}
			otherResponse := create("OtherInventoryConnection", true)
			otherID := directoryFixtureSCIMID(t, otherResponse, 201)
			// Reuse a genuine native resource for the isolation fixture, without
			// re-running the exact service-account epoch's one-time bootstrap.
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,'inventory-other-source',credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,$2,effect_digest
 FROM scim.connections WHERE connection_id=$1`, x.scope.ConnectionID, string(directoryUserDriftCommandID(t))); err != nil {
				t.Fatal("seed the other retained connection without a substitute runtime", err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET connection_id='inventory-other-source' WHERE resource_id=$1`, otherID); err != nil {
				t.Fatal("retain the genuine resource outside the selected source", err)
			}
			inspector := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
			request := directoryUserInventoryDriftRequest(generation)
			request.Budget.Resources = 5
			observed, err := x.groups.ObserveDirectorySource(f.ctx, x.scope)
			if err != nil {
				t.Fatal(err)
			}
			native, err := x.groups.ReadDirectoryUserInventory(f.ctx, observed, request.Budget)
			if err != nil || !native.Complete || len(native.Users) != 5 {
				t.Fatal("the native source did not retain the five expected Users", err)
			}
			before := captureDirectoryUserInventoryDriftState(t, x)
			report, err := inspector.ObserveInventoryDrift(f.ctx, request)
			if err != nil || !report.Complete || len(report.Users) != len(native.Users) {
				t.Fatal("complete inventory drift without known IDs or deltas was unavailable", err)
			}
			for i, entry := range report.Users {
				if entry.Source != native.Users[i] || entry.Source.ResourceID == otherID {
					t.Fatal("inventory drift changed an exact native identity/revision or crossed the configured connection")
				}
				kind := scimorganization.DirectoryMembershipDriftMissingSourceGrant
				state := scimpostgres.DirectoryMembershipUserActive
				revision := active.ETag
				local := false
				switch entry.Source.ResourceID {
				case activeID:
					if entry.Source.UserID != canonicalLocal {
						t.Fatal("the SCIM resource ID replaced its persisted local identity")
					}
				case x.userID:
					local, revision = true, localResponse.ETag
				case inactiveID:
					state, revision, kind = scimpostgres.DirectoryMembershipUserInactive, inactive.ETag, scimorganization.DirectoryMembershipDriftInSync
					if mode == ssopg.DirectorySyncApply {
						kind = scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant
					}
				case deletedID:
					state, revision, kind = scimpostgres.DirectoryMembershipUserDeleted, scim.Version(`"`+string(entry.Source.CommandID)+`"`), scimorganization.DirectoryMembershipDriftInSync
				case unprovenID:
					state, revision, kind = 0, "", scimorganization.DirectoryMembershipDriftConflict
				default:
					t.Fatal("the report contained an unknown or cross-connection resource")
				}
				if entry.Source.State != state || entry.Source.Revision != revision || entry.Drift.Kind != kind || entry.Drift.LocalGrant != local || entry.Drift.OtherSource {
					t.Fatal("inventory drift changed current source state or independent local attribution")
				}
			}
			request.Budget.Resources--
			if report, err := inspector.ObserveInventoryDrift(f.ctx, request); err != nil || report.Complete || report.Users != nil {
				t.Fatal("over-cap inventory drift disclosed a usable prefix", err)
			}
			request.Budget.Resources++
			request.Budget.Bytes = 1
			if report, err := inspector.ObserveInventoryDrift(f.ctx, request); err != nil || report.Complete || report.Users != nil {
				t.Fatal("over-byte inventory drift disclosed a usable prefix", err)
			}
			if captureDirectoryUserInventoryDriftState(t, x) != before {
				t.Fatal("inventory inspection changed source resources, generations, exact grants, independent access or protected effects")
			}
		})
	}
}

func TestNativeDirectoryUserInventoryDriftRequiresDistinctCurrentAuthority(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687})
	f := x.provider.f
	generation := x.start(t)
	worker, targeted := directoryUserDriftWorkers(t, x, x.userID)
	request := directoryUserInventoryDriftRequest(generation)
	before := captureDirectoryUserInventoryDriftState(t, x)
	for _, service := range []*ssopg.DirectoryUserSyncService{worker, targeted} {
		if report, err := service.ObserveInventoryDrift(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
			t.Fatal("Apply or target-known inspection permission allowed a complete connection inventory", err)
		}
	}
	inspector := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	unknownID := directoryUserDriftCommandID(t)
	for _, change := range []func(*ssopg.DirectoryUserInventoryDriftRequest){
		func(r *ssopg.DirectoryUserInventoryDriftRequest) { r.GenerationID = unknownID },
		func(r *ssopg.DirectoryUserInventoryDriftRequest) { r.ProviderID = "unrelated-provider" },
		func(r *ssopg.DirectoryUserInventoryDriftRequest) { r.MappingVersion++ },
		func(r *ssopg.DirectoryUserInventoryDriftRequest) { r.PredecessorCheckpoint[0] ^= 1 },
		func(r *ssopg.DirectoryUserInventoryDriftRequest) { r.Budget.Resources = 0 },
		func(r *ssopg.DirectoryUserInventoryDriftRequest) { r.Budget.Resources = 129 },
	} {
		invalid := request
		change(&invalid)
		if report, err := inspector.ObserveInventoryDrift(f.ctx, invalid); err == nil || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
			t.Fatal("foreign, stale or invalid inventory request disclosed a report", err)
		}
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if report, err := inspector.ObserveInventoryDrift(canceled, request); err == nil || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
		t.Fatal("canceled inventory drift disclosed a report", err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("rejected inventory inspection changed protected native state")
	}
	stopped, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: generation.ID, ExpectedVersion: generation.Version, Key: directoryGenerationKey(t, "inventory-drift-cancel")})
	if err != nil || stopped.Generation.State != ssopg.DirectorySyncCanceled {
		t.Fatal("cancel the actual generation", err)
	}
	before = captureDirectoryUserInventoryDriftState(t, x)
	if report, err := inspector.ObserveInventoryDrift(f.ctx, request); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
		t.Fatal("a canceled generation disclosed inventory drift", err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("canceled-generation inspection changed retained native state")
	}
}
