//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const (
	scimRetirementTenant     = identity.TenantID("AAAAAAAAAAAAAAAAAAAAAQ")
	scimRetirementOrg        = organization.ID("AAAAAAAAAAAAAAAAAAAAAg")
	scimRetirementConnection = scim.ConnectionID("AAAAAAAAAAAAAAAAAAAABA")
	scimRetirementSibling    = scim.ConnectionID("AAAAAAAAAAAAAAAAAAAABQ")
	scimRetirementForeign    = scim.ConnectionID("AAAAAAAAAAAAAAAAAAAABg")
)

type providerDeletionSCIMRetirementProfile interface {
	WithProviderDeletionSCIMRetirement(scimpg.ManagedConnectionServiceConfig) (*ssopg.ProviderService, error)
}

type providerDeletionSCIMRetirer interface {
	RetireProviderSCIMConnection(context.Context, sso.ProviderID, organization.CascadeID, uint64, scim.ConnectionID, uint64, identity.CommandID) (identity.CommandResult, error)
}

// Canonical managed identifiers are deliberately different from the historical
// ULID organization fixture. Only this tenant's original owner is authorized.
type nativeSCIMRetirementPolicy struct{ deny bool }

func (p nativeSCIMRetirementPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if !p.deny && c.PolicyRevision == 1 && c.Request.Tenant == authorization.TenantID(scimRetirementTenant) &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == "owner" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func (p nativeSCIMRetirementPolicy) ObserveProviderDeleteAuthorization(ctx context.Context, c authorization.DecisionContext, epoch uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
	decision, err := p.Decide(ctx, c)
	if c.Request.Action != "org:sso-write" || c.Request.Resource.ID != authorization.ResourceID(scimRetirementOrg) {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderDeleteAuthorizationEvidence{Context: c.Clone(), Decision: decision,
		ActorAuthorizationVersion: epoch, ValidUntil: c.Request.Environment.Time.Add(time.Minute)}, err
}

type nativeSCIMRetirementFixture struct {
	f         *orgFixture
	config    ssopg.ProviderServiceConfig
	provider  sso.ProviderID
	cascade   organization.LifecycleCascadeResult
	preserved string
}

func newNativeSCIMRetirementFixture(t *testing.T) nativeSCIMRetirementFixture {
	t.Helper()
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.CounterPreparationMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 310}, Version: 311}, Version: 312}, Version: 313}, Version: 314}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var preparation migrationList
	for _, step := range history {
		if step.Version() >= 310 {
			preparation = append(preparation, step)
		}
	}
	f := newOrgFixtureWithIdentities(t, []identity.TenantID{scimRetirementTenant}, []identity.UserID{"owner", "member"},
		preparation, organizationpg.CredentialAuthorityMigrationSource{Version: 315}, ssopg.ProviderMigrationSource{Version: 320})
	installProviderEnable(t, f)
	installNativeProviderDeletionHistory(t, f, true)
	for _, source := range []migrations.Source{
		scimpg.ManagedConnectionsMigrationSource{Base: scimpg.UsersMigrationSource{Base: scimpg.MigrationSource{Version: 880}, Version: 881}, Version: 882},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load the native managed SCIM history", err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install native managed SCIM history", err)
			}
		}
	}
	// Existing physical organization state is a fixture, not deletion evidence.
	// Provider admission and every retirement still use the real native owners.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 VALUES($1,$2,'scim-retirement','SCIM retirement','active',1,2,1,1)`, string(scimRetirementTenant), string(scimRetirementOrg)); err != nil {
		t.Fatal("seed canonical current organization", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships
 (tenant_id,organization_id,user_id,role,state,version,authorization_version)
 VALUES($1,$2,'owner','owner','active',1,1),($1,$2,'member','member','active',1,1)`, string(scimRetirementTenant), string(scimRetirementOrg)); err != nil {
		t.Fatal("seed real current owner and non-owner membership", err)
	}
	for _, actor := range []identity.UserID{"owner", "member"} {
		scope, err := organizationpg.OrganizationAuthorityScope(scimRetirementTenant, scimRetirementOrg, actor)
		if err != nil {
			t.Fatal("resolve the actual organization-scoped actor policy authority", err)
		}
		if _, err := authoritypg.InitializeAuthority(f.ctx, f.pool.Raw(), scope, time.Second); err != nil {
			t.Fatal("initialize current canonical organization actor authority", err)
		}
	}
	organizations, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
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
	policy := kernel.CommandQueryPolicy{Authorization: nativeSCIMRetirementPolicy{}, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig("sso-providers", [32]byte{0x95}, policy)
	if err != nil {
		t.Fatal(err)
	}
	config := ssopg.ProviderServiceConfig{Clock: clock.System{}, MaximumDuration: 4 * time.Second,
		Sessions: f.sessions, Session: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second},
		Profile: f.profile, LookupKeys: map[uint32]session.DigestKey{1: f.key}, Organizations: organizations,
		Authorization: nativeSCIMRetirementPolicy{}, PolicyID: "sso-providers", PolicyVersion: 1, Counters: nativeRisk(t), RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x96}}, QueryPolicy: &policy, AdmissionPolicy: &policy},
		Envelope: crypto, KeyReference: "provider-custody"}
	base, err := ssopg.NewProviderService(f.pool, config, f.auth(string(scimRetirementTenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose real canonical owner provider service", err)
	}
	registration := providerRequest(t, "https://scim-retirement.example.com", "canonical-scim-retirement-provider")
	registration.OrganizationID = string(scimRetirementOrg)
	created, err := base.ProviderRegisterOidc(f.ctx, registration)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Provider.ID == "" || created.Provider.Enabled {
		t.Fatal("register the actual disabled provider with the current canonical organization owner", err)
	}
	x := nativeSCIMRetirementFixture{f: f, config: config, provider: sso.ProviderID(created.Provider.ID)}
	for _, connection := range []struct {
		id       scim.ConnectionID
		provider string
	}{
		{scimRetirementConnection, string(x.provider)}, {scimRetirementSibling, string(x.provider)}, {scimRetirementForeign, "independent-provider"},
	} {
		if _, err := identity.ParseSubjectID(string(connection.id)); err != nil {
			t.Fatal("fixture must use genuinely canonical managed IDs", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES($1,$2,$3,$4,'retained-fixture-credential',sha256('retained-credential'),sha256('retained-configuration'),1,'active',clock_timestamp()+interval '1 hour',1,1,$5,sha256('retained-effect'))`,
			string(scimRetirementTenant), string(scimRetirementOrg), connection.provider, string(connection.id), string(commandID(t))); err != nil {
			t.Fatal("seed existing exact physical SCIM credential binding", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 VALUES($1,$2,$3,$4,$5,'remove-membership')`, string(scimRetirementTenant), string(scimRetirementOrg), connection.provider, string(connection.id), []byte(`[{"source":"userName","target":"username","writable":true}]`)); err != nil {
			t.Fatal("seed exact managed metadata before provider deletion", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest)
 VALUES($1,$2,$3,$4,'retained-resource','member','retained-member',sha256('retained-member'),'retained-external',$5,$6,sha256('resource-effect'))`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider), string(scimRetirementConnection), []byte(`{"userName":"retained-member"}`), string(commandID(t))); err != nil {
		t.Fatal("seed retained original SCIM resource and identity relationship", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=2 WHERE tenant_id=$1 AND provider_id=$2`, string(scimRetirementTenant), string(x.provider)); err != nil {
		t.Fatal("retain existing provider hold history", err)
	}
	admin := nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, false)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(x.provider), ExpectedVersion: 1})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit native provider tombstone before retiring any exact connection", err)
	}
	x.cascade = deleted.Cascade
	x.preserved = nativeSCIMRetirementPreserved(t, x)
	return x
}

func nativeSCIMRetirementAdmin(t *testing.T, x nativeSCIMRetirementFixture, pool *database.Pool, actor string, deny, selectSCIM bool) *ssopg.ProviderService {
	t.Helper()
	base, err := ssopg.NewProviderService(pool, x.config, x.f.auth(string(scimRetirementTenant), actor), "127.0.0.1")
	if err != nil {
		t.Fatal("reconstruct current provider administration", err)
	}
	base, err = base.ForOrganization(string(scimRetirementOrg))
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("fixture-contract-" + consumer))}
	}
	base, err = base.WithProviderDeletion(ssopg.ProviderDeletionConfig{Authorization: nativeSCIMRetirementPolicy{deny: deny}, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !selectSCIM {
		return base
	}
	profile, ok := any(base).(providerDeletionSCIMRetirementProfile)
	if !ok {
		t.Fatal("native provider deletion has no explicit exact managed SCIM retirement profile")
	}
	selected, err := profile.WithProviderDeletionSCIMRetirement(scimpg.ManagedConnectionServiceConfig{
		Sessions: x.f.sessions, Authorization: nativeSCIMRetirementPolicy{}, PolicyVersion: 1, MaximumDuration: time.Second,
		CursorKey: [32]byte{0xa9}, Limits: scim.DefaultLimits(), Writes: nil})
	if err != nil || selected == nil || selected == base {
		t.Fatal("select detached retirement-only SCIM adapter on the exact provider primary", err)
	}
	return selected
}

func nativeSCIMRetirer(t *testing.T, service *ssopg.ProviderService) providerDeletionSCIMRetirer {
	t.Helper()
	retirer, ok := any(service).(providerDeletionSCIMRetirer)
	if !ok {
		t.Fatal("native provider deletion has no command-owned exact SCIM retirement")
	}
	return retirer
}

func nativeSCIMRetirementPreserved(t *testing.T, x nativeSCIMRetirementFixture) string {
	t.Helper()
	var state string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c),
 'connections',(SELECT jsonb_agg(CASE WHEN c.connection_id=$1 THEN to_jsonb(c)-'state'-'version' ELSE to_jsonb(c) END ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`, string(scimRetirementConnection)).Scan(&state); err != nil {
		t.Fatal("observe exact retained scope and pending deletion without exposing secrets", err)
	}
	return state
}

func assertNativeSCIMRetirement(t *testing.T, x nativeSCIMRetirementFixture, retired bool) {
	t.Helper()
	state, version := "active", "1"
	if retired {
		state, version = "revoked", "2"
	}
	var exact bool
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT c.state=$5 AND c.version::text=$6
 AND p.deletion_legal_hold AND p.deletion_legal_hold_version=2 AND NOT p.enabled
 AND d.state='pending' AND d.generation=1 AND d.legal_hold AND d.legal_hold_version=2
 AND p.deletion_cascade_id=d.cascade_id
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=d.cascade_id AND u.generation=d.generation)
 FROM scim.connections c JOIN sso_providers.providers p USING(tenant_id,organization_id,provider_id)
 JOIN sso_providers.provider_deletion_cascades d ON d.cascade_id=p.deletion_cascade_id
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider), string(scimRetirementConnection), state, version).Scan(&exact); err != nil || !exact {
		t.Fatal("exact connection state, legal hold and all nine pending consumers must retain native scope", err)
	}
	if nativeSCIMRetirementPreserved(t, x) != x.preserved {
		t.Fatal("exact connection retirement changed a sibling, retained directory data, hold history or provider deletion consumer")
	}
}

func TestNativeProviderDeletionSCIMRetirementRequiresSelectionAndCurrentScope(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	f, c := x.f, x.cascade
	retire := func(service *ssopg.ProviderService, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, connection scim.ConnectionID, version uint64) (identity.CommandResult, error) {
		return nativeSCIMRetirer(t, service).RetireProviderSCIMConnection(f.ctx, provider, cascade, generation, connection, version, "")
	}
	base := nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, false)
	if result, err := retire(base, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1); !errors.Is(err, sso.ErrForbidden) || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("unselected profile must not retire native SCIM", err)
	}
	var before int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, denied := range []struct {
		name, actor string
		policy      bool
		provider    sso.ProviderID
		cascade     organization.CascadeID
		generation  uint64
	}{
		{"policy", "owner", true, x.provider, c.CascadeID, c.Generation},
		{"member", "member", false, x.provider, c.CascadeID, c.Generation},
		{"provider", "owner", false, "independent-provider", c.CascadeID, c.Generation},
		{"cascade", "owner", false, x.provider, organization.CascadeID(commandID(t)), c.Generation},
		{"generation", "owner", false, x.provider, c.CascadeID, c.Generation + 1},
	} {
		t.Run(denied.name, func(t *testing.T) {
			service := nativeSCIMRetirementAdmin(t, x, f.pool, denied.actor, denied.policy, true)
			result, err := retire(service, denied.provider, denied.cascade, denied.generation, scimRetirementConnection, 1)
			if !errors.Is(err, sso.ErrForbidden) || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil {
				t.Fatal("current authorization and exact admitted scope must deny without a managed retirement result", err)
			}
			var after int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands`).Scan(&after); err != nil || after != before {
				t.Fatal("unauthorized scope reserved a command before current deletion admission", err)
			}
			assertNativeSCIMRetirement(t, x, false)
		})
	}
	service := nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true)
	for _, target := range []struct {
		name    string
		id      scim.ConnectionID
		version uint64
	}{
		{"stale", scimRetirementConnection, 7}, {"foreign-connection", scimRetirementForeign, 1}, {"missing-connection", "AAAAAAAAAAAAAAAAAAAABw", 1},
	} {
		t.Run(target.name, func(t *testing.T) {
			result, err := retire(service, x.provider, c.CascadeID, c.Generation, target.id, target.version)
			var notCommitted identity.NotCommittedError
			knownRefusal := errors.As(err, &notCommitted) && result.Outcome == identity.CommitOutcomeNotCommitted && result.Validate() == nil
			denied := errors.Is(err, sso.ErrForbidden) || errors.Is(err, sso.ErrConflict)
			if !knownRefusal && !denied {
				t.Fatal("stale or foreign connection must not disclose a committed retirement", err)
			}
			assertNativeSCIMRetirementWithholdsSuccess(t, result)
			assertNativeSCIMRetirement(t, x, false)
		})
	}
	result, err := retire(service, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding.RecordID != string(scimRetirementConnection) || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("authorized native command must retire exactly the original current managed connection", err)
	}
	assertNativeSCIMRetirement(t, x, true)
	replay, err := retire(nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true), x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("restart must recover the original exact result, not infer success from current revoked state", err)
	}
	assertNativeSCIMRetirement(t, x, true)
}

func TestNativeProviderDeletionSCIMRetirementLostUpdateCommitRecoversOriginal(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	f, c := x.f, x.cascade
	pool, fault := providerLossPool(t, f, "UPDATE scim.connections")
	lossy := nativeSCIMRetirer(t, nativeSCIMRetirementAdmin(t, x, pool, "owner", false, true))
	result, err := lossy.RetireProviderSCIMConnection(f.ctx, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" {
		t.Fatal("lost actual UPDATE COMMIT reply must retain original command custody and withhold provisional success", err)
	}
	assertNativeSCIMRetirementWithholdsSuccess(t, result)
	assertNativeSCIMRetirement(t, x, true)
	service := nativeSCIMRetirer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true))
	original, err := service.RetireProviderSCIMConnection(f.ctx, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1, "")
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || original.Binding.CommandID != unknown.CommandID || original.Binding.RecordID != string(scimRetirementConnection) || original.Feature == nil || original.Feature.BeforeVersion != 1 || original.Feature.AfterVersion != 2 {
		t.Fatal("fresh service must recover exact original committed command after real lost reply", err)
	}
	if out, err := service.RetireProviderSCIMConnection(f.ctx, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1, unknown.CommandID); err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.Feature != nil {
		t.Fatal("committed unknown command must not become a failed retry anchor", err)
	}
	replayed, err := nativeSCIMRetirer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true)).RetireProviderSCIMConnection(f.ctx, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, 1, "")
	if err != nil || !reflect.DeepEqual(replayed, original) {
		t.Fatal("exact restart replay must preserve the original result without duplicate native effects", err)
	}
	var audits, events int
	var scoped bool
	var payload []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-deletion.retire-scim-connection' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='scim.provider_connection.retired.v1'),
 (SELECT bool_and(subject_id=$1) FROM audit.records WHERE action='identity.sso.provider-deletion.retire-scim-connection' AND outcome=1),
 (SELECT payload FROM outbox_messages WHERE topic='scim.provider_connection.retired.v1')`, string(scimRetirementConnection)).Scan(&audits, &events, &scoped, &payload); err != nil || audits != 1 || events != 1 || !scoped {
		t.Fatal("lost reply recovery must retain one exact success audit and lifecycle event", err)
	}
	var event struct {
		SubjectID     string `json:"subject_id"`
		BeforeVersion string `json:"before_version"`
		AfterVersion  string `json:"after_version"`
	}
	if err := json.Unmarshal(payload, &event); err != nil || event.SubjectID != string(scimRetirementConnection) || event.BeforeVersion != "1" || event.AfterVersion != "2" {
		t.Fatal("retirement audit and lifecycle version stream must name the exact connection, not the shared cascade", err)
	}
	assertNativeSCIMRetirement(t, x, true)
}

func assertNativeSCIMRetirementWithholdsSuccess(t *testing.T, result identity.CommandResult) {
	t.Helper()
	if result.Outcome == identity.CommitOutcomeCommitted || result.AuditEventID != "" ||
		(result.Feature != nil && (result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 0)) {
		t.Fatal("unresolved or rejected retirement disclosed a committed audit or connection successor")
	}
}
