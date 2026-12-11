//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type managedDirectoryDeletionFixture struct {
	directoryGroupApplyFixture
	managed *scimpostgres.ManagedConnectionService
	created scimpostgres.ConnectionCreateResult
	sibling scimpostgres.ConnectionCreateResult
	admin   organization.Authentication
}

func TestNativeDirectorySyncReconcilesHeldGroupAfterManagedSCIMDeletion(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	generation := x.start(t)
	batch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	edge, err := batch.Deltas[0].GroupMembership()
	if err != nil {
		t.Fatal(err)
	}
	lossPool, fault := providerLossPool(t, f, "SET state='reconciling',pending_batch")
	lossProvider, err := ssopg.NewProviderService(lossPool, x.provider.config, x.admin, "127.0.0.1")
	if err != nil {
		t.Fatal("compose actual lost-acknowledgment provider", err)
	}
	lossProvider, err = lossProvider.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lossSync, err := lossProvider.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := x.worker(t, lossSync).Apply(f.ctx, generation.ID, batch)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || unknown.Checkpoint != ([32]byte{}) {
		t.Fatal("real committed Group lost acknowledgment did not retain its predecessor", err)
	}
	held := generation
	held.State, held.Version = ssopg.DirectorySyncReconciling, generation.Version+1
	if observed, err := x.sync.Status(f.ctx, generation.ID); err != nil || observed != held {
		t.Fatal("unacknowledged Group changed the predecessor or counted unsettled work", err)
	}
	readOriginal := func() []byte {
		t.Helper()
		var wire []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND command_id=decode(translate($3,'-_','+/')||'==','base64')
 AND state='committed' AND result_version=1`, string(x.scope.TenantID), sso.DirectoryTeamMembershipOperation().OperationID,
			string(edge.CommandID)).Scan(&wire); err != nil {
			t.Fatal("read actual original committed Group receipt", err)
		}
		return wire
	}
	originalWire := readOriginal()
	var original sso.Completion
	if json.Unmarshal(originalWire, &original) != nil || original.Validate() != nil || original.Binding.CommandID != edge.CommandID ||
		original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("lost acknowledgment has no genuine committed original Group receipt")
	}
	completedBatch, err := sso.NewDirectoryApplyResult(batch, []sso.Completion{original})
	if err != nil {
		t.Fatal(err)
	}
	next, err := completedBatch.NextCheckpoint(batch)
	if err != nil || next == held.Checkpoint {
		t.Fatal("original receipt does not determine its successor", err)
	}
	beforeDelete := managedDirectoryDeletionEffects(t, f)
	if beforeDelete.groupCommands != 1 || beforeDelete.groupAudits != 1 || beforeDelete.groupEvents != 1 {
		t.Fatal("lost acknowledgment did not retain exactly one original Group command, audit and event")
	}
	organizationRepo, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	grant := organizationpg.DirectoryTeamGrantScope{TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID,
		ProviderID: organization.ID(x.scope.ProviderID), ConnectionID: organization.ID(x.scope.ConnectionID),
		GroupID: organization.ID(x.groupID), TeamID: directoryTestTeam, UserID: identity.UserID(x.userID)}
	if observed, err := organizationRepo.ObserveDirectoryTeamMembership(f.ctx, grant); err != nil || !observed.Source || observed.Local || observed.Version != 1 {
		t.Fatal("committed original Group did not install its exact source contribution", err)
	}
	deleted, err := x.managed.ConnectionDelete(f.ctx, scimpostgres.ConnectionDeleteRequest{Authentication: x.admin,
		Selector: scim.ConnectionDeleteRequest{ConnectionID: x.created.Connection.Scope().ProviderConnectionID, ExpectedVersion: x.created.Connection.Version()}})
	if err != nil || deleted.Validate() != nil || !deleted.Deletion.LocalAuthorityDenied || deleted.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("real managed connection deletion did not establish pending local denial", err)
	}
	if observed, err := x.sync.Status(f.ctx, generation.ID); err != nil || observed != held {
		t.Fatal("managed deletion silently settled the held SSO generation", err)
	}
	if after := managedDirectoryDeletionEffects(t, f); after.grants != beforeDelete.grants || after.groupCommands != beforeDelete.groupCommands ||
		after.groupAudits != beforeDelete.groupAudits || after.groupEvents != beforeDelete.groupEvents || !bytes.Equal(readOriginal(), originalWire) {
		t.Fatal("managed deletion changed the original Group effect or receipt")
	}
	deletion := scimpostgres.ConnectionDeletionBulkScope{Connection: x.created.Connection.Scope(), CascadeID: deleted.Deletion.Cascade.CascadeID,
		Generation: deleted.Deletion.Cascade.Generation}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT aggregate_version,trigger_event_id FROM scim.connection_delete_cascades
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND cascade_id=$5 AND state='pending'`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID,
		string(deletion.CascadeID)).Scan(&deletion.AggregateVersion, &deletion.TriggerEventID); err != nil {
		t.Fatal("read the actual admitted deletion's retained identity", err)
	}
	restartedSource, err := x.managed.SelectDirectoryStartSource(x.scope)
	if err != nil {
		t.Fatal("recompose bearerless source ownership after real deletion", err)
	}
	selected, err := x.sync.WithManagedSCIMSource(restartedSource)
	if err != nil {
		t.Fatal(err)
	}
	request := ssopg.DirectorySyncSCIMDeletionGroupRequest{Deletion: deletion, GenerationID: generation.ID,
		ExpectedVersion: held.Version, Batch: batch, Key: directoryGenerationKey(t, "managed-directory-settle-original")}
	mapping := x.workerConfig(t).Mapping
	before := managedDirectoryDeletionEffects(t, f)
	for _, field := range []string{"live-sibling", "cascade", "batch"} {
		t.Run(field, func(t *testing.T) {
			changed := request
			changed.Key = directoryGenerationKey(t, "managed-directory-reject-"+field)
			switch field {
			case "live-sibling":
				changed.Deletion.Connection = x.sibling.Connection.Scope()
			case "cascade":
				changed.Deletion.Generation++
			case "batch":
				changed.Batch = x.batch(t, generation, sso.DirectoryMembershipAdd)
			}
			if result, err := selected.ReconcileSCIMDeletionGroup(f.ctx, mapping, changed); err == nil ||
				!reflect.DeepEqual(result, ssopg.DirectorySyncSCIMDeletionGroupResult{}) {
				t.Fatal("mismatched deletion or batch settled the held original", err)
			}
			if observed, err := x.sync.Status(f.ctx, generation.ID); err != nil || observed != held {
				t.Fatal("rejected settlement changed generation or counts", err)
			}
		})
	}
	denied, err := x.provider.base.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{deny: true})
	if err != nil {
		t.Fatal(err)
	}
	denied, err = denied.WithManagedSCIMSource(restartedSource)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := denied.ReconcileSCIMDeletionGroup(f.ctx, mapping, request); err == nil ||
		!reflect.DeepEqual(result, ssopg.DirectorySyncSCIMDeletionGroupResult{}) {
		t.Fatal("current administrator denial disclosed or settled the original", err)
	}
	if after := managedDirectoryDeletionEffects(t, f); after != before {
		t.Fatal("rejected requests changed original protected effects or settlement success history")
	}
	settled, err := selected.ReconcileSCIMDeletionGroup(f.ctx, mapping, request)
	want := held
	want.State, want.Version, want.Checkpoint = ssopg.DirectorySyncCanceled, held.Version+1, next
	want.ReadCount, want.AppliedCount = 1, 1
	if err != nil || settled.Generation != want || settled.Completion.Validate() != nil || settled.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("human settlement did not cancel with exactly the committed original successor and counts", err)
	}
	if observed, err := selected.Status(f.ctx, generation.ID); err != nil || observed != want {
		t.Fatal("settlement response differs from actual canceled generation", err)
	}
	after := managedDirectoryDeletionEffects(t, f)
	if after.grants != before.grants || after.groupCommands != before.groupCommands || after.groupAudits != before.groupAudits ||
		after.groupEvents != before.groupEvents || after.settlements != before.settlements+1 || after.settlementAudits != before.settlementAudits+1 ||
		after.settlementEvents != before.settlementEvents+1 || !bytes.Equal(readOriginal(), originalWire) {
		t.Fatal("settlement repeated original effects or omitted its own single successful history")
	}
	for range 2 {
		replayed, err := selected.ReconcileSCIMDeletionGroup(f.ctx, mapping, request)
		if err != nil || !reflect.DeepEqual(replayed, settled) || managedDirectoryDeletionEffects(t, f) != after {
			t.Fatal("exact keyed settlement replay changed receipt, cursor, counts or effects", err)
		}
	}
	if result, err := denied.ReconcileSCIMDeletionGroup(f.ctx, mapping, request); err == nil ||
		!reflect.DeepEqual(result, ssopg.DirectorySyncSCIMDeletionGroupResult{}) {
		t.Fatal("committed settlement replay bypassed current administrator authorization", err)
	}
	siblingScope := x.sibling.Connection.Scope()
	live, err := x.managed.DirectoryGroupsSource(f.ctx, scim.Scope{TenantID: siblingScope.TenantID, OrganizationID: siblingScope.OrganizationID,
		ProviderID: string(siblingScope.ProviderID), ConnectionID: string(siblingScope.ProviderConnectionID)})
	if err != nil || live == nil {
		t.Fatal("settling the deleted source denied its live managed sibling", err)
	}
	if _, err := live.ObserveDirectorySource(f.ctx, scim.Scope{TenantID: siblingScope.TenantID, OrganizationID: siblingScope.OrganizationID,
		ProviderID: string(siblingScope.ProviderID), ConnectionID: string(siblingScope.ProviderConnectionID)}); err != nil {
		t.Fatal("managed sibling lost its original source authority", err)
	}
	if observed, err := selected.Status(f.ctx, generation.ID); err != nil || observed != want || !bytes.Equal(readOriginal(), originalWire) {
		t.Fatal("replay changed the canceled generation or original Group history", err)
	}
}

type managedDirectoryDeletionEffectState struct {
	grants                                          string
	groupCommands, groupAudits, groupEvents         int
	settlements, settlementAudits, settlementEvents int
}

func managedDirectoryDeletionEffects(t *testing.T, f *orgFixture) managedDirectoryDeletionEffectState {
	t.Helper()
	var out managedDirectoryDeletionEffectState
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT coalesce(jsonb_agg(to_jsonb(g) ORDER BY group_id,team_id,user_id),'[]'::jsonb)::text FROM organization.directory_team_grants g),
 (SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action=$1 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1'),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.directory-sync-scim-deletion' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-scim-deletion' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.scim_deletion_reconciled.v1')`, sso.DirectoryTeamMembershipOperation().OperationID).
		Scan(&out.grants, &out.groupCommands, &out.groupAudits, &out.groupEvents, &out.settlements, &out.settlementAudits, &out.settlementEvents); err != nil {
		t.Fatal("observe original Group effects and successful deletion-settlement history", err)
	}
	return out
}

func newManagedDirectoryDeletionFixture(t *testing.T) managedDirectoryDeletionFixture {
	t.Helper()
	return newManagedDirectoryDeletionFixtureWithProfile(t, managedDirectoryDeletionProfile{})
}

type managedDirectoryDeletionProfile struct {
	externalIDs bool
}

func newManagedDirectoryDeletionFixtureWithProfile(t *testing.T, profile managedDirectoryDeletionProfile) managedDirectoryDeletionFixture {
	t.Helper()
	const tenant = identity.TenantID("AAAAAAAAAAAAAAAAAAAAAQ")
	const actor = identity.UserID("AAAAAAAAAAAAAAAAAAAAAg")
	const org = organization.ID("AAAAAAAAAAAAAAAAAAAAAw")
	f, config := newManagedDirectoryDeletionOrgFixture(t, tenant, actor)
	admin := f.auth(string(tenant), string(actor))
	f.domains = organization.DomainConfig{Version: 1, MaximumClaims: 5, EvidenceMaximumAge: time.Hour}
	var err error
	f.domainEvidence, err = organizationpg.NewDomainEvidenceSource(enableProofObserver{}, [32]byte{0x43})
	if err != nil {
		t.Fatal(err)
	}
	f.compose(t)
	configureManagedDirectoryOrganization(t, f)
	createdOrg, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: admin, CommandID: commandID(t),
		ID: org, Slug: "managed-directory", Name: "Managed directory", CorrelationID: "managed-directory"}, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare canonical organization", err)
	}
	if out, err := f.service.Execute(f.ctx, createdOrg); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create canonical organization through its native owner", err)
	}
	base, err := ssopg.NewProviderService(f.pool, config, admin, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	registration := providerRequest(t, "https://managed-directory.example.com", "managed-directory-provider")
	registration.OrganizationID = string(org)
	registered, err := base.ProviderRegisterOidc(f.ctx, registration)
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("register canonical native provider", err)
	}
	base, err = base.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	installProviderCredentials(t, f)
	credentialBinding := sso.CredentialReferenceContext{TenantID: string(tenant), OrganizationID: string(org), ProviderID: registered.Provider.ID,
		Protocol: "oidc", Purpose: "client-secret", Generation: 1, ProviderVersion: 1, Audience: "identity.sso.provider.credentials-rotate",
		EnvelopeKeyID: config.KeyReference, IssuedAt: time.Now().UTC().Truncate(time.Microsecond)}
	credentialBinding.ExpiresAt = credentialBinding.IssuedAt.Add(time.Minute)
	aad, err := credentialBinding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := config.Envelope.Encrypt(f.ctx, envelope.EncryptRequest{Plaintext: bytes.Repeat([]byte{0x83}, 32), KeyReference: config.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := sso.NewEncryptedCredentialReference(f.ctx, config.Envelope, wire, credentialBinding)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := ssopg.NewProviderCredentialsService(base, ssopg.ProviderCredentialsConfig{
		Authorization: credentialPolicyOwner{policy: managedDirectoryHumanPolicy{}, until: time.Now().UTC().Add(time.Hour)},
		IngressKeyID:  "provider-custody", MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := credentials.ProviderCredentialsRotate(f.ctx, sso.ProviderCredentialsRotateRequest{
		CommandID: commandID(t), ProviderID: registered.Provider.ID, ExpectedVersion: 1, CredentialReference: credential,
		OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || rotated.Version != 2 {
		t.Fatal("install canonical provider credential", err)
	}
	claim := organization.DomainClaimRequest{Authentication: admin, CommandID: commandID(t), OrganizationID: org,
		ClaimID: "managed-directory-domain", OrganizationVersion: 1, Domain: registration.Domains[0], CorrelationID: "managed-directory-domain"}
	reservation, err := f.service.PrepareReserveDomain(f.ctx, claim, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.service.Execute(f.ctx, reservation); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("reserve canonical organization domain", err)
	}
	domains, err := f.service.DomainEvidence(admin, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	claim.CommandID, claim.OrganizationVersion, claim.ClaimVersion = commandID(t), 2, 1
	preparedProof, err := domains.Prepare(f.ctx, organization.DomainEvidenceRequest{Claim: claim})
	if err != nil {
		t.Fatal(err)
	}
	proved, err := domains.ApplyDomainEvidence(f.ctx, preparedProof)
	if err != nil {
		t.Fatal("prove canonical provider domain", err)
	}
	installProviderEnable(t, f)
	enabler, err := base.WithProviderEnableAuthorization(managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := enabler.ObserveProviderCredentialCheckpoint(f.ctx, registered.Provider.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := enabler.ProviderEnable(f.ctx, sso.ProviderEnableRequest{ProviderID: registered.Provider.ID, ExpectedVersion: 2,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proved.Proof), ProofVersion: proved.Proof.ProofVersion},
		CredentialCheckpoint:  checkpoint, IdempotencyKey: directoryGenerationKey(t, "managed-directory-enable")})
	if err != nil || !enabled.Provider.Enabled {
		t.Fatal("enable canonical native provider", err)
	}
	canonical, err := (kernel.CanonicalRequestMigrationSource{Base: f.history, Version: 680}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	groupsHistory := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	installNativeDirectoryGeneration(t, f, ssopg.ProviderCredentialsMigrationSource{Version: 322}, ssopg.ProviderEnableMigrationSource{Version: 323},
		migrationList(canonical[len(canonical)-1:]), scimpostgres.ManagedConnectionsMigrationSource{Base: groupsHistory, Version: 684},
		scimpostgres.ManagedConnectionDeletionMigrationSource{Version: 685, StateVersion: 686, ValidationVersion: 687},
		scimpostgres.ManagedConnectionDeletionHoldMigrationSource{Version: 688},
		organizationpg.TeamMigrationSource{Version: 689}, organizationpg.TeamLifecycleMigrationSource{Version: 690},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 691})
	managed := newManagedDirectoryDeletionSource(t, f, admin)
	path, err := scim.ParseMappingPath("userName", nil, scim.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	mappings, err := scim.NewMappingSet([]scim.Mapping{{Source: path, Target: "scim_user_name", Writable: true}})
	if err != nil {
		t.Fatal(err)
	}
	create := func(provider scim.ProviderID, key string) scimpostgres.ConnectionCreateResult {
		t.Helper()
		out, err := managed.ConnectionCreate(f.ctx, scimpostgres.ConnectionCreateRequest{Authentication: admin, OrganizationID: org,
			ProviderID: provider, Mappings: mappings, IdempotencyKey: directoryGenerationKey(t, key)})
		if err != nil || out.Bearer.Token() == "" {
			t.Fatal("create actual managed source and issue original bearer", err)
		}
		return out
	}
	created := create(scim.ProviderID(registered.Provider.ID), "managed-directory-source")
	sibling := create(scim.ProviderID(registered.Provider.ID), "managed-directory-sibling")
	connection := created.Connection.Scope()
	scope := scim.Scope{TenantID: tenant, OrganizationID: org, ProviderID: string(connection.ProviderID), ConnectionID: string(connection.ProviderConnectionID)}
	userExternalIDField, groupExternalIDField := "", ""
	if profile.externalIDs {
		userExternalIDField = `,"externalId":"managed-directory-external-user"`
		groupExternalIDField = `,"externalId":"managed-directory-external-group"`
		user, err := managed.ExecuteManagedProvisioning(f.ctx, tenant, scim.Request{Operation: scim.UserCreate, Credential: sibling.Bearer,
			IdempotencyKey: "managed-directory-sibling-user", ContentType: "application/scim+json",
			Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedDirectorySiblingMember","active":true,"externalId":"managed-directory-sibling-user"}`)})
		if err != nil {
			t.Fatal("provision a genuine live sibling User with an external ID to preserve", err)
		}
		directoryFixtureSCIMID(t, user, 201)
	}
	user, err := managed.ExecuteManagedProvisioning(f.ctx, tenant, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer,
		IdempotencyKey: "managed-directory-user", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedDirectoryMember","active":true` + userExternalIDField + `}`)})
	if err != nil {
		t.Fatal("provision actual managed User", err)
	}
	resource := directoryFixtureSCIMID(t, user, 201)
	var localUser string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
		string(tenant), string(org), scope.ProviderID, scope.ConnectionID, resource).Scan(&localUser); err != nil || localUser != resource {
		t.Fatal("managed User did not retain the actual canonical local identity mapping", err)
	}
	group, err := managed.ExecuteManagedAdmittedGroupCreate(f.ctx, tenant, scim.Request{Operation: scim.GroupCreate, Credential: created.Bearer,
		IdempotencyKey: "managed-directory-group", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed directory group","members":[{"value":"` + resource + `","type":"User"}]` + groupExternalIDField + `}`)},
		scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
	if err != nil {
		t.Fatal("provision actual managed Group edge", err)
	}
	groupID := directoryFixtureSCIMID(t, group, 201)
	seedManagedDirectoryDeletionTeam(t, f, admin, scope, identity.UserID(localUser))
	groups, err := managed.DirectoryGroupsSource(f.ctx, scope)
	if err != nil {
		t.Fatal("select exact live managed Groups source", err)
	}
	source, err := managed.SelectDirectoryStartSource(scope)
	if err != nil {
		t.Fatal(err)
	}
	sync, err := base.DirectorySync(scope.ConnectionID, managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	sync, err = sync.WithManagedSCIMSource(source)
	if err != nil {
		t.Fatal(err)
	}
	return managedDirectoryDeletionFixture{directoryGroupApplyFixture: directoryGroupApplyFixture{
		provider: providerEnableFixture{f: f, base: base, config: config}, providerVersion: enabled.Provider.Version,
		sync: sync, groups: groups, scope: scope, groupID: groupID, userID: localUser}, managed: managed, created: created, sibling: sibling, admin: admin}
}

func newManagedDirectoryDeletionSource(t *testing.T, f *orgFixture, admin organization.Authentication) *scimpostgres.ManagedConnectionService {
	t.Helper()
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(admin.TenantID) &&
			(d.Request.Subject.Kind == authorization.SubjectUser || d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor)
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig("managed-directory", [32]byte{0xcf}, query)
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: "managed-directory", Version: 1, Fields: []identity.FieldPolicy{{Name: "scim_user_name",
		Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone,
		InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem,
		Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1}}}
	fields, err := identity.NewAttributeProcessor(schema, policy, func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
		return value, nil
	}, identity.AttributeProcessorConfig{Clock: clock.System{}, MaximumDuration: time.Second, PolicyVersion: 1,
		ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
			_, err := identity.ParseSubjectID(string(id))
			return err
		},
		ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"managed-directory-envelope": bytes.Repeat([]byte{0xd5}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authoritypg.InitializeAuthority(f.ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: authorization.TenantID(admin.TenantID),
		PolicyNamespace: f.profile.PolicyNamespace, SubjectID: directoryTestActor}, time.Second); err != nil {
		t.Fatal("initialize genuine managed provisioning authority", err)
	}
	provisioning := scimpostgres.Config{ActorID: directoryTestActor, PolicyID: "managed-directory", PolicyVersion: 1,
		ConfigurationID: "managed-directory-v1", Authorization: policy, AuthorityNamespace: f.profile.PolicyNamespace,
		GlobalAuthorityID: f.profile.GlobalAuthorityID, Fields: fields, FieldSchema: schema, UserNameField: "scim_user_name", RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {0xd3}}, QueryPolicy: &query, AdmissionPolicy: &query},
		IntentKey: [32]byte{0xd4}, ActiveEnvelopeKeyID: "managed-directory-envelope", Limits: scim.DefaultLimits(),
		BaseURL: "https://directory.example.test/scim/v2", MaximumDuration: 3 * time.Second}
	managed, err := scimpostgres.NewManagedConnectionService(f.pool, scimpostgres.ManagedConnectionServiceConfig{
		Sessions: f.sessions, Authorization: policy, PolicyVersion: 1, MaximumDuration: 3 * time.Second, CursorKey: [32]byte{0x78}, Limits: scim.DefaultLimits(),
		Writes: &scimpostgres.ManagedConnectionWriteConfig{SessionStorage: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second},
			Provisioning: provisioning, Keyring: keys, CredentialKey: [32]byte{0x79}, CredentialLifetime: time.Hour}})
	if err != nil {
		t.Fatal("compose actual managed SCIM owner", err)
	}
	return managed
}

func (f managedDirectoryDeletionFixture) workerConfig(t *testing.T) ssopg.DirectorySyncGroupEdgesConfig {
	t.Helper()
	config := f.directoryGroupApplyFixture.workerConfig(t)
	config.AuthorityNamespace = f.provider.f.profile.PolicyNamespace
	return config
}

func (f managedDirectoryDeletionFixture) worker(t *testing.T, sync *ssopg.DirectorySyncService) *ssopg.DirectoryGroupSyncService {
	t.Helper()
	worker, err := sync.WithGroupEdges(f.workerConfig(t))
	if err != nil {
		t.Fatal("select managed directory Group writer with the installed principal policy namespace", err)
	}
	return worker
}

func seedManagedDirectoryDeletionTeam(t *testing.T, f *orgFixture, admin organization.Authentication, scope scim.Scope, user identity.UserID) {
	t.Helper()
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	member, err := f.service.PrepareAddMember(f.ctx, organization.MemberRequest{Authentication: admin, CommandID: commandID(t),
		OrganizationID: scope.OrganizationID, UserID: user, Role: organization.RoleMember, OrganizationVersion: owner.Version,
		CorrelationID: "managed-directory-member"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.service.Execute(f.ctx, member); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish local organization member through native owner", err)
	}
	for _, statement := range []string{
		`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id) VALUES($1,$2,$3)`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES($1,$2,$3,'Existing local team',1)`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, string(scope.TenantID), string(scope.OrganizationID), directoryTestTeam); err != nil {
			t.Fatal("seed existing local team fixture", err)
		}
	}
}

type managedDirectoryHumanPolicy struct{}

func (managedDirectoryHumanPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if d.PolicyRevision == 1 && d.Request.Tenant == "AAAAAAAAAAAAAAAAAAAAAQ" &&
		d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAg" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

type managedDirectoryAdminPolicy struct{ deny bool }

func (p managedDirectoryAdminPolicy) ObserveProviderEnableAuthorization(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
	decision, err := (managedDirectoryHumanPolicy{}).Decide(ctx, d)
	if p.deny || d.Request.Action != "org:sso-write" {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderEnableAuthorizationEvidence{Context: d.Clone(), Decision: decision,
		ActorAuthorizationVersion: epoch, ValidUntil: d.Request.Environment.Time.Add(time.Minute)}, err
}

func (p managedDirectoryAdminPolicy) ObserveDirectorySyncAuthorization(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	return p.ObserveProviderEnableAuthorization(ctx, d, epoch)
}

func configureManagedDirectoryOrganization(t *testing.T, f *orgFixture) {
	t.Helper()
	policy := managedDirectoryHumanPolicy{}
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	coordinator, err := kernel.NewCoordinator(f.pool, f.configuration.Registry, kernel.CoordinatorConfig{
		MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
		RetainedFingerprintKeys: map[uint32][32]byte{1: {0x45}}, QueryPolicy: &query})
	if err != nil {
		t.Fatal(err)
	}
	f.configuration.Authorization, f.configuration.Coordinator = policy, coordinator
	f.service, err = organizationpg.NewService(f.participant, f.configuration)
	if err != nil {
		t.Fatal("compose canonical organization policy with the native coordinator", err)
	}
}

func newManagedDirectoryDeletionOrgFixture(t *testing.T, tenant identity.TenantID, actor identity.UserID) (*orgFixture, ssopg.ProviderServiceConfig) {
	t.Helper()
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.CounterPreparationMigrationSource{
		Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 310},
			Version: 311}, Version: 312}, Version: 313}, Version: 314}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var additions migrationList
	for _, step := range history {
		if step.Version() >= 310 {
			additions = append(additions, step)
		}
	}
	f := newOrgFixtureWithIdentities(t, []identity.TenantID{tenant}, []identity.UserID{actor}, additions,
		organizationpg.CredentialAuthorityMigrationSource{Version: 315}, organizationpg.DomainClaimMigrationSource{Version: 316},
		organizationpg.DomainEvidenceMigrationSource{Version: 317}, ssopg.ProviderMigrationSource{Version: 320})
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"provider-custody": bytes.Repeat([]byte{0x94}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Authorization: managedDirectoryHumanPolicy{}, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig("sso-providers", [32]byte{0x95}, query)
	if err != nil {
		t.Fatal(err)
	}
	return f, ssopg.ProviderServiceConfig{Clock: clock.System{}, MaximumDuration: 4 * time.Second,
		Sessions: f.sessions, Session: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second},
		Profile: f.profile, LookupKeys: map[uint32]session.DigestKey{1: f.key}, Organizations: repository,
		Authorization: managedDirectoryHumanPolicy{}, PolicyID: "sso-providers", PolicyVersion: 1,
		Counters: nativeRisk(t), RequestKeys: requestKeys, Envelope: crypto, KeyReference: "provider-custody",
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {0x96}}, QueryPolicy: &query, AdmissionPolicy: &query}}
}
