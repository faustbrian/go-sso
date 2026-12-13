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
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func newDirectoryRetainedRoleInventoryJourney(t *testing.T) (directoryGroupApplyFixture, ssopg.DirectorySyncGroupRolesConfig, ssopg.DirectorySyncGroupEdgesConfig) {
	t.Helper()
	x, roles, ordinary := newDirectoryRoleJourney(t)
	f := x.provider.f
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	history := append(migrationList(nil), x.generationHistory...)
	for _, source := range []migrations.Source{
		organizationpg.ProviderRoleGrantMigrationSource{Version: 700},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 701},
		ssopg.ProviderRoleSourceMigrationSource{Version: 702},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 703, ValidationVersion: 704},
	} {
		more, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, more...)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("install existing native source inventory prerequisites", err)
	}
	// The optional projection does not backfill pre-existing providers. Seed
	// this fixture through the original owner projector at the exact live
	// primary provider/mapping versions; subsequent lifecycle writes retain the
	// real SSO trigger and both owners' ordinary read fences.
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source(tenant_id::text,organization_id::text,provider_id::text,metadata_version,COALESCE(metadata_mapping_version,mapping_version),enabled)
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID); err != nil {
		t.Fatal("project existing fixture provider through its owner", err)
	}
	return x, roles, ordinary
}

func newDirectoryRetainedRoleNativeUserJourney(t *testing.T) (directoryGroupApplyFixture, ssopg.DirectorySyncGroupRolesConfig) {
	t.Helper()
	x, roles, _ := newDirectoryRetainedRoleInventoryJourney(t)
	f := x.provider.f
	// The shared role fixture intentionally links a SCIM resource to a different
	// existing local member. Native User lifecycle requires its real kernel ID;
	// provision a separate genuine User instead of rewriting that projection.
	created, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: x.bearer,
		IdempotencyKey: "retained-role-canonical-user", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"RetainedRoleNativeUser","displayName":"Retained role native User","active":true}`)})
	if err != nil {
		t.Fatal("provision authoritative native User for lifecycle coverage", err)
	}
	userID := directoryFixtureSCIMID(t, created, 201)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	current, err := repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	f.add(t, string(x.scope.TenantID), userID, organization.RoleMember, current.Version)
	group, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: x.groupID, IfMatch: x.groupETag,
		IdempotencyKey: "retained-role-canonical-member", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Directory group","members":[{"type":"User","value":"` + userID + `"}]}`)})
	if err != nil || group.Status != 200 {
		t.Fatal("select authoritative native User through public Group lifecycle", err)
	}
	x.userID, x.groupETag = userID, group.ETag
	roles.Mapping, err = scimorganization.NewDirectoryRoleMapper(scimorganization.DirectoryRoleMappingConfig{
		Directory: scimorganization.DirectoryMappingConfig{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID,
			ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
			Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}},
			Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: userID, UserID: identity.UserID(userID)}}},
		Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: x.groupID, TeamID: directoryTestTeam, RoleID: "directory-reader"}},
	})
	if err != nil {
		t.Fatal("map exact authoritative native User to the retained role", err)
	}
	return x, roles
}

func captureDirectoryRetainedRoleUserState(t *testing.T, x directoryGroupApplyFixture, generation identity.CommandID, user identity.UserID) directoryRoleDriftState {
	t.Helper()
	// The shared snapshot retains every organization table and protected effect.
	// Replace its baseline member observation with this case's exact native User.
	state := captureDirectoryRoleDriftState(t, x, generation)
	if user == directoryRoleReader {
		return state
	}
	repository, err := organizationpg.NewRepository(x.provider.f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	state.attribution, err = repository.ObserveDirectoryTeamRoleAttribution(x.provider.f.ctx, organizationpg.DirectoryTeamGrantScope{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: organization.ID(x.scope.ProviderID),
		ConnectionID: organization.ID(x.scope.ConnectionID), GroupID: organization.ID(x.groupID), TeamID: directoryTestTeam, UserID: user,
	}, "directory-reader")
	if err != nil {
		t.Fatal("observe the exact authoritative native User attribution", err)
	}
	return state
}

func assertDirectoryRetainedRoleUserUnchanged(t *testing.T, x directoryGroupApplyFixture, generation identity.CommandID, user identity.UserID, before directoryRoleDriftState) {
	t.Helper()
	if captureDirectoryRetainedRoleUserState(t, x, generation, user) != before {
		t.Fatal("retained-role preview changed exact native User attribution, organization state, generation or protected effects")
	}
}

func directoryRetainedRoleInventoryPolicy(x directoryGroupApplyFixture) directoryRolePolicy {
	inspection := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(x.scope.TenantID) &&
			d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor &&
			d.Request.Action == "identity.sso.directory-sync-inspect-retained-role-inventory-drift"
	})
	return directoryRolePolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := inspection.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
}

func directoryRetainedRoleInventoryRequest(g ssopg.DirectorySyncGeneration) ssopg.DirectoryRetainedRoleInventoryDriftRequest {
	return ssopg.DirectoryRetainedRoleInventoryDriftRequest{GenerationID: g.ID, ProviderID: g.Provider,
		MappingVersion: g.MappingVersion, PredecessorCheckpoint: g.Checkpoint, Limit: 128}
}

func directoryRetainedRoleInventoryInspector(t *testing.T, x directoryGroupApplyFixture, config ssopg.DirectorySyncGroupRolesConfig) *ssopg.DirectoryGroupRoleSyncService {
	t.Helper()
	config.ApplyAuthorization = directoryRetainedRoleInventoryPolicy(x)
	inspector, err := x.sync.WithGroupRoles(config)
	if err != nil {
		t.Fatal("compose independent retained-role inventory inspector", err)
	}
	return inspector
}

func directoryRetainedRoleInventoryGrant(t *testing.T, x directoryGroupApplyFixture, config ssopg.DirectorySyncGroupRolesConfig) ssopg.DirectorySyncGeneration {
	t.Helper()
	g := x.start(t)
	worker, err := x.sync.WithGroupRoles(config)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := worker.ApplyGeneration(x.provider.f.ctx, directoryRoleDriftRequest(g, x.batch(t, g, sso.DirectoryMembershipAdd)))
	if err != nil || len(applied.ChildOutcomes) != 1 || applied.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish retained role using ordinary native Apply", err)
	}
	current, err := x.sync.Status(x.provider.f.ctx, g.ID)
	if err != nil || current.Checkpoint != applied.Checkpoint {
		t.Fatal("read exact applied checkpoint", err)
	}
	return current
}

func TestNativeDirectoryRetainedRoleInventoryDriftDiscoversHistoricalEdgesWithoutIDs(t *testing.T) {
	for _, withdrawal := range []string{"direct edge withdrawal", "Group tombstone", "User tombstone"} {
		t.Run(withdrawal, func(t *testing.T) {
			var x directoryGroupApplyFixture
			var config ssopg.DirectorySyncGroupRolesConfig
			roleUser := identity.UserID(directoryRoleReader)
			if withdrawal == "User tombstone" {
				x, config = newDirectoryRetainedRoleNativeUserJourney(t)
				roleUser = identity.UserID(x.userID)
			} else {
				x, config, _ = newDirectoryRetainedRoleInventoryJourney(t)
			}
			f, ctx := x.provider.f, x.provider.f.ctx
			// An independent native team membership must survive every preview.
			g := x.start(t)
			before := captureDirectoryRetainedRoleUserState(t, x, g.ID, roleUser)
			prepared, err := f.service.PrepareAddTeamMember(ctx, organization.TeamMemberRequest{
				Authentication: f.auth(directoryTestTenant, "owner"), CommandID: commandID(t), OrganizationID: x.scope.OrganizationID,
				OrganizationVersion: before.attribution.Membership.OrganizationVersion, TeamID: directoryTestTeam,
				TeamVersion: before.attribution.Membership.TeamVersion, UserID: roleUser,
				OrganizationMemberVersion: before.attribution.Membership.MemberVersion, CorrelationID: "retained-role-inventory-local",
			}, "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			if added, err := f.service.Execute(ctx, prepared); err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("establish independent local membership", err)
			}
			worker, err := x.sync.WithGroupRoles(config)
			if err != nil {
				t.Fatal(err)
			}
			applied, err := worker.ApplyGeneration(ctx, directoryRoleDriftRequest(g, x.batch(t, g, sso.DirectoryMembershipAdd)))
			if err != nil || len(applied.ChildOutcomes) != 1 || applied.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("ordinary native role Apply", err)
			}
			g, err = x.sync.Status(ctx, g.ID)
			if err != nil || g.Checkpoint != applied.Checkpoint {
				t.Fatal(err)
			}
			request := directoryRetainedRoleInventoryRequest(g)
			inspector := directoryRetainedRoleInventoryInspector(t, x, config)
			before = captureDirectoryRetainedRoleUserState(t, x, g.ID, roleUser)
			report, err := inspector.ObserveRetainedInventoryDrift(ctx, request)
			if err != nil || !report.Complete || len(report.Roles) != 1 {
				t.Fatal("discover role without caller-supplied edge IDs", err)
			}
			entry := report.Roles[0]
			if entry.Retained.Scope.GroupID != organization.ID(x.groupID) || entry.Retained.Scope.TeamID != directoryTestTeam ||
				entry.Retained.Scope.UserID != roleUser || entry.Retained.Retained.MemberResourceID != organization.ID(x.userID) ||
				entry.Retained.Retained.RoleID != "directory-reader" || entry.Retained.RetainedGrantVersion == 0 ||
				entry.Drift != (ssopg.DirectoryGroupRoleDrift{Kind: ssopg.DirectoryGroupRoleDriftInSync, Source: scimpostgres.DirectoryGroupEdgePresent, LocalMembership: true}) {
				t.Fatal("report lost the concrete historical parent/role/User mapping or current source")
			}
			assertDirectoryRetainedRoleUserUnchanged(t, x, g.ID, roleUser, before)
			switch withdrawal {
			case "direct edge withdrawal":
				x.withdrawSourceMember(t)
			case "Group tombstone":
				deleted, err := x.groups.Execute(ctx, scim.Request{Operation: scim.GroupDelete, Credential: x.bearer, ResourceID: x.groupID, IfMatch: x.groupETag, IdempotencyKey: "retained-role-inventory-group-delete"})
				if err != nil || deleted.Status != 204 {
					t.Fatal("native Group deletion", err)
				}
			case "User tombstone":
				user, err := x.native.Execute(ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
				if err != nil {
					t.Fatal(err)
				}
				deleted, err := x.native.Execute(ctx, scim.Request{Operation: scim.UserDelete, Credential: x.bearer, ResourceID: x.userID, IfMatch: user.ETag, IdempotencyKey: "retained-role-inventory-user-delete"})
				if err != nil || deleted.Status != 204 {
					t.Fatal("native User deletion", err)
				}
			}
			before = captureDirectoryRetainedRoleUserState(t, x, g.ID, roleUser)
			report, err = inspector.ObserveRetainedInventoryDrift(ctx, request)
			wantSource := scimpostgres.DirectoryGroupEdgeAbsent
			if withdrawal == "User tombstone" {
				wantSource = scimpostgres.DirectoryGroupEdgeInactiveUser
			}
			if err != nil || !report.Complete || len(report.Roles) != 1 || report.Roles[0].Retained != entry.Retained ||
				report.Roles[0].Drift != (ssopg.DirectoryGroupRoleDrift{Kind: ssopg.DirectoryGroupRoleDriftUnexpected, Source: wantSource, LocalMembership: true}) {
				t.Fatal("withdrawn exact native source hid its independently retained role", err)
			}
			if withdrawal == "User tombstone" && (report.Roles[0].User.State != scimpostgres.DirectoryMembershipUserDeleted || report.Roles[0].User.Revision == "") {
				t.Fatal("canonical User tombstone lost its native revision")
			}
			assertDirectoryRetainedRoleUserUnchanged(t, x, g.ID, roleUser, before)
		})
	}
}

func TestNativeDirectoryRetainedRoleInventoryDriftUnprovenAndStale(t *testing.T) {
	for _, change := range []string{"missing Group", "missing User", "changed local link", "inactive User", "unmapped historical resource", "mismatched provider provenance", "mismatched connection provenance", "stale binding", "malformed Group"} {
		t.Run(change, func(t *testing.T) {
			var x directoryGroupApplyFixture
			var config ssopg.DirectorySyncGroupRolesConfig
			roleUser := identity.UserID(directoryRoleReader)
			if change == "inactive User" {
				x, config = newDirectoryRetainedRoleNativeUserJourney(t)
				roleUser = identity.UserID(x.userID)
			} else {
				x, config, _ = newDirectoryRetainedRoleInventoryJourney(t)
			}
			g := directoryRetainedRoleInventoryGrant(t, x, config)
			f, ctx := x.provider.f, x.provider.f.ctx
			var err error
			kind, source := ssopg.DirectoryGroupRoleDriftConflict, scimpostgres.DirectoryGroupEdgeUnproven
			switch change {
			case "missing Group":
				_, err = f.pool.Raw().Exec(ctx, `DELETE FROM scim.groups WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID)
			case "missing User":
				_, err = f.pool.Raw().Exec(ctx, `DELETE FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.userID)
			case "changed local link":
				_, err = f.pool.Raw().Exec(ctx, `UPDATE scim.users SET user_id='directory-local-reader' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.userID)
			case "inactive User":
				user, readErr := x.native.Execute(ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
				if readErr != nil {
					t.Fatal(readErr)
				}
				_, err = x.native.Execute(ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: user.ETag,
					ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
				source = scimpostgres.DirectoryGroupEdgeInactiveUser
			case "unmapped historical resource":
				config.Mapping, err = scimorganization.NewDirectoryRoleMapper(scimorganization.DirectoryRoleMappingConfig{
					Directory: scimorganization.DirectoryMappingConfig{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
						Groups: []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}}, Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: "directory-local-reader"}}},
					Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: x.groupID, TeamID: directoryTestTeam, RoleID: "directory-reader"}},
				})
			case "mismatched provider provenance", "mismatched connection provenance", "stale binding":
				column := "provider_version"
				if change == "mismatched connection provenance" {
					column = "connection_version"
				}
				if change == "stale binding" {
					column = "binding_version"
				}
				_, err = f.pool.Raw().Exec(ctx, `UPDATE organization.directory_team_role_grants SET `+column+`=`+column+`+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND provider_id=$4 AND connection_id=$5 AND group_id=$6 AND team_id=$7`, string(x.scope.TenantID), string(x.scope.OrganizationID), directoryRoleReader, x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam)
				kind, source = ssopg.DirectoryGroupRoleDriftStale, scimpostgres.DirectoryGroupEdgePresent
			case "malformed Group":
				_, err = f.pool.Raw().Exec(ctx, `UPDATE scim.groups SET resource=convert_to('{}','UTF8') WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID)
			}
			if err != nil {
				t.Fatal("establish isolated changed owner state", err)
			}
			before := captureDirectoryRetainedRoleUserState(t, x, g.ID, roleUser)
			report, err := directoryRetainedRoleInventoryInspector(t, x, config).ObserveRetainedInventoryDrift(ctx, directoryRetainedRoleInventoryRequest(g))
			if change == "malformed Group" {
				if err == nil || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
					t.Fatal("malformed source returned a usable prefix", err)
				}
			} else if err != nil || !report.Complete || len(report.Roles) != 1 || report.Roles[0].Drift != (ssopg.DirectoryGroupRoleDrift{Kind: kind, Source: source}) {
				t.Fatal("unproven or mismatched historical evidence inferred absence or concealed stale provenance", err)
			}
			assertDirectoryRetainedRoleUserUnchanged(t, x, g.ID, roleUser, before)
		})
	}
}

func TestNativeDirectoryRetainedRoleInventoryDriftAdmissionBudgetsAndCheckpoint(t *testing.T) {
	x, config, ordinary := newDirectoryRetainedRoleInventoryJourney(t)
	f, ctx := x.provider.f, x.provider.f.ctx
	g := x.start(t)
	inspector := directoryRetainedRoleInventoryInspector(t, x, config)
	request := directoryRetainedRoleInventoryRequest(g)
	if report, err := inspector.ObserveRetainedInventoryDrift(ctx, request); err != nil || !report.Complete || len(report.Roles) != 0 {
		t.Fatal("empty retained inventory", err)
	}
	// An ordinary membership-only parent consumes budget but never becomes a
	// retained role candidate or a synthetic missing-role report.
	membership, err := x.sync.WithGroupEdges(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := membership.ApplyGeneration(ctx, ssopg.DirectoryGroupApplyRequest{GenerationID: g.ID, ProviderID: g.Provider, MappingVersion: g.MappingVersion, PredecessorCheckpoint: g.Checkpoint, Deltas: x.batch(t, g, sso.DirectoryMembershipAdd).Deltas})
	if err != nil || len(applied.ChildOutcomes) != 1 || applied.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish membership-only parent", err)
	}
	g, err = x.sync.Status(ctx, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if report, err := inspector.ObserveRetainedInventoryDrift(ctx, request); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("obsolete checkpoint returned inventory", err)
	}
	request = directoryRetainedRoleInventoryRequest(g)
	for _, change := range []string{"provider", "mapping", "generation"} {
		invalid := request
		switch change {
		case "provider":
			invalid.ProviderID = "other-provider"
		case "mapping":
			invalid.MappingVersion++
		case "generation":
			invalid.GenerationID = commandID(t)
		}
		if report, err := inspector.ObserveRetainedInventoryDrift(ctx, invalid); err == nil || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
			t.Fatal("foreign or stale request scope disclosed inventory", change, err)
		}
	}
	if report, err := inspector.ObserveRetainedInventoryDrift(ctx, request); err != nil || !report.Complete || len(report.Roles) != 0 {
		t.Fatal("membership-only parent synthesized role drift", err)
	}
	worker, err := x.sync.WithGroupRoles(config)
	if err != nil {
		t.Fatal(err)
	}
	if report, err := worker.ObserveRetainedInventoryDrift(ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("Apply permission disclosed retained inventory", err)
	}
	_, exactInspector := directoryRoleDriftWorkers(t, x, config)
	if report, err := exactInspector.ObserveRetainedInventoryDrift(ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("target-known drift permission disclosed retained inventory", err)
	}
	for _, limit := range []uint16{0, 129} {
		invalid := request
		invalid.Limit = limit
		if report, err := inspector.ObserveRetainedInventoryDrift(ctx, invalid); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
			t.Fatal("invalid parent budget admitted", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if report, err := inspector.ObserveRetainedInventoryDrift(canceled, request); err == nil || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("canceled preview disclosed inventory", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,active,version,organization_member_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,'other-retained-group',team_id,user_id,false,version,organization_member_version FROM organization.directory_team_grants
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam, directoryRoleReader); err != nil {
		t.Fatal("establish second retained parent", err)
	}
	before := captureDirectoryRoleDriftState(t, x, g.ID)
	request.Limit = 1
	if report, err := inspector.ObserveRetainedInventoryDrift(ctx, request); err != nil || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("over-budget parents disclosed a prefix or were filtered before budgeting", err)
	}
	assertDirectoryRoleDriftUnchanged(t, x, g.ID, before)
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,active,version,organization_member_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,'bounded-parent-'||n::text,team_id,user_id,false,version,organization_member_version
 FROM organization.directory_team_grants CROSS JOIN generate_series(1,126) AS n
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam, directoryRoleReader); err != nil {
		t.Fatal("establish maximum finite parent inventory", err)
	}
	request.Limit = 128
	before = captureDirectoryRoleDriftState(t, x, g.ID)
	if report, err := inspector.ObserveRetainedInventoryDrift(ctx, request); err != nil || !report.Complete || len(report.Roles) != 0 {
		t.Fatal("exactly 128 membership-only parents did not produce complete role-empty inventory", err)
	}
	assertDirectoryRoleDriftUnchanged(t, x, g.ID, before)
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,active,version,organization_member_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,'last-over-budget-parent',team_id,user_id,false,version,organization_member_version
 FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.groupID, directoryTestTeam, directoryRoleReader); err != nil {
		t.Fatal("establish 129th retained parent", err)
	}
	before = captureDirectoryRoleDriftState(t, x, g.ID)
	if report, err := inspector.ObserveRetainedInventoryDrift(ctx, request); err != nil || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("129 parents disclosed a prefix at maximum budget", err)
	}
	assertDirectoryRoleDriftUnchanged(t, x, g.ID, before)
}

func TestNativeDirectoryRetainedRoleInventoryDriftSupportsExactDryRunGeneration(t *testing.T) {
	x, config, _ := newDirectoryRetainedRoleInventoryJourney(t)
	started, err := x.sync.Start(x.provider.f.ctx, ssopg.DirectorySyncStartRequest{
		ProviderID: sso.ProviderID(x.scope.ProviderID), ProviderVersion: x.providerVersion, MappingVersion: 1,
		Mode: ssopg.DirectorySyncDryRun, Key: directoryGenerationKey(t, "retained-role-inventory-dry-run"),
	})
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted || started.Generation.Mode != ssopg.DirectorySyncDryRun {
		t.Fatal("start exact native dry-run generation", err)
	}
	before := captureDirectoryRoleDriftState(t, x, started.Generation.ID)
	report, err := directoryRetainedRoleInventoryInspector(t, x, config).ObserveRetainedInventoryDrift(x.provider.f.ctx, directoryRetainedRoleInventoryRequest(started.Generation))
	if err != nil || !report.Complete || len(report.Roles) != 0 {
		t.Fatal("exact dry-run generation did not support ID-free retained-role preview", err)
	}
	assertDirectoryRoleDriftUnchanged(t, x, started.Generation.ID, before)
}
