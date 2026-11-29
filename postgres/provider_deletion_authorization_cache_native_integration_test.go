//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	projectionvalkey "github.com/faustbrian/go-authorization/v4/valkey"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	native "github.com/valkey-io/valkey-go"
)

// Advance always reaches the actual selected Valkey transport. The one-shot
// lost reply models an unknown external result, not a fake invalidation.
type authorizationCacheNativeStore struct {
	projection     *projectionvalkey.ScopedEpochProjection
	prefix         string
	loseNext, lost atomic.Bool
	hits           atomic.Int64
	mu             sync.Mutex
	keys           map[string]struct{}
	entry          [32]byte
	epoch          uint64
	wire           []byte
}

func (s *authorizationCacheNativeStore) LifecycleProjectionDigest() ([32]byte, error) {
	return s.projection.LifecycleProjectionDigest()
}

func (s *authorizationCacheNativeStore) Advance(ctx context.Context, epoch uint64) (uint64, error) {
	floor, err := s.projection.Advance(ctx, epoch)
	if err == nil && s.loseNext.CompareAndSwap(true, false) {
		s.lost.Store(true)
		return 0, errors.New("fixture lost the actual Valkey Advance reply")
	}
	return floor, err
}

func (s *authorizationCacheNativeStore) Read(ctx context.Context, entry [32]byte, epoch uint64) ([]byte, bool, error) {
	wire, hit, err := s.projection.Read(ctx, entry, epoch)
	if err == nil && hit {
		s.hits.Add(1)
	}
	return wire, hit, err
}

func (s *authorizationCacheNativeStore) Write(ctx context.Context, entry [32]byte, epoch uint64, wire []byte, ttl time.Duration) (bool, error) {
	written, err := s.projection.Write(ctx, entry, epoch, wire, ttl)
	if err == nil && written {
		s.mu.Lock()
		s.keys[fmt.Sprintf("%s:entry:%x:%d", s.prefix, entry, epoch)] = struct{}{}
		s.entry, s.epoch, s.wire = entry, epoch, bytes.Clone(wire)
		s.mu.Unlock()
	}
	return written, err
}

func authorizationCacheNativeProjection(t *testing.T, client native.Client, tenant identity.TenantID, org organization.ID) *authorizationCacheNativeStore {
	t.Helper()
	frame, err := json.Marshal([]string{"native-sso-authorization-cache-test", string(commandID(t)), string(tenant), string(org), "organization.effective-role.direct-provider.v1"})
	if err != nil {
		t.Fatal(err)
	}
	scope := sha256.Sum256(frame)
	projection, err := projectionvalkey.NewScopedEpochProjection(client, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "authorization:scoped-epoch:v1:{" + hex.EncodeToString(scope[:]) + "}"
	store := &authorizationCacheNativeStore{projection: projection, prefix: prefix, keys: map[string]struct{}{prefix + ":floor": {}}}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		store.mu.Lock()
		keys := make([]string, 0, len(store.keys))
		for key := range store.keys {
			keys = append(keys, key)
		}
		store.mu.Unlock()
		if err := client.Do(ctx, client.B().Del().Key(keys...).Build()).Error(); err != nil {
			t.Error("cleanup exact task-owned projection keys failed")
		}
	})
	return store
}

func authorizationCacheNativePreserved(t *testing.T, fixture nativeProviderOrganizationRetirementFixture) string {
	t.Helper()
	var state string
	if err := fixture.x.f.pool.Raw().QueryRow(fixture.x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM sso_providers.provider_deletion_cascades c),
 'siblings',(SELECT jsonb_agg(to_jsonb(u) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE consumer_id<>'authorization/valkey'),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_retirements p),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,role_id) FROM organization.custom_roles r),
 'bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,organization_id,user_id,role_id) FROM organization.role_bindings b),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`).Scan(&state); err != nil {
		t.Fatal("observe held history, actual role authority and independently applied consumers", err)
	}
	return state
}

func TestNativeProviderDeletionAuthorizationCacheUsesRealValkeyAndOriginalProof(t *testing.T) {
	address := os.Getenv("GOLIB_SSO_AUTHORIZATION_VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("optional real Valkey fixture unavailable: GOLIB_SSO_AUTHORIZATION_VALKEY_TEST_ADDR is unset; cache integration remains unverified")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("authorization cache acceptance requires an explicit loopback Valkey fixture")
	}
	client, err := native.NewClient(native.ClientOption{InitAddress: []string{address}, PipelineMultiplex: -1})
	if err != nil {
		t.Fatal("configured real Valkey fixture unavailable", err)
	}
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	if err := client.Do(ctx, client.B().Ping().Build()).Error(); err != nil {
		cancel()
		t.Fatal("configured real Valkey fixture did not answer", err)
	}
	cancel()
	var store *authorizationCacheNativeStore
	var repository *organizationpg.Repository
	var permissions *organization.Service
	var warmEpoch uint64
	checkPermission := func(f *orgFixture, org organization.ID, action string, want authorization.Outcome) {
		t.Helper()
		view, err := permissions.Get(f.ctx, organization.ReadRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: org, CorrelationID: "native-cache-current-owner"})
		if err != nil {
			t.Fatal(err)
		}
		decision, err := permissions.CheckPermission(f.ctx, organization.PermissionCheckRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: org, OrganizationVersion: view.Organization.Version, Action: authorization.Action(action), ResourceType: "project", ResourceID: "one", CorrelationID: "native-cache-current-permission"})
		if err != nil || decision.Outcome != want {
			t.Fatal("actual current native permission disagrees with retained local/provider role authority", action, decision.Outcome, err)
		}
	}
	fixture := newNativeProviderOrganizationRetirementFixtureBeforeDelete(t, func(x *providerEnableFixture, provider sso.ProviderID) {
		f, tenant, org := x.f, x.proof.TenantID, x.proof.OrganizationID
		f.dynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 8, Catalog: []organization.Permission{{ID: "provider-only-view", Action: "provider.view", ResourceType: "project"}, {ID: "local-view", Action: "local.view", ResourceType: "project"}}}
		f.compose(t)
		for _, role := range []struct{ id, permission string }{{"provider-only", "provider-only-view"}, {"local-only", "local-view"}} {
			statements, err := json.Marshal([]organization.RoleStatement{{PermissionID: role.permission, ResourceID: "one", Effect: authorization.Allow}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) VALUES($1,$2,$3,$4,1,'active',$5)`, string(tenant), string(org), role.id, role.id, statements); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state) VALUES($1,$2,'local-only','owner',1,1,'active')`, string(tenant), string(org)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
 SELECT tenant_id,organization_id,'owner',provider_id,generation,mapping_version,1,now(),now(),ARRAY['provider-only'] FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(tenant), string(org), string(provider)); err != nil {
			t.Fatal(err)
		}
		store = authorizationCacheNativeProjection(t, client, tenant, org)
		var err error
		repository, err = organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second}, organizationpg.ProviderRoleProjectionConfig{TenantID: tenant, OrganizationID: org, Store: store, Envelope: x.config.Envelope, KeyReference: x.config.KeyReference})
		if err != nil {
			t.Fatal(err)
		}
		x.config.Organizations = repository
		permissions, err = organization.NewService(f.sessions, repository, fixturePolicy{}, f.configuration.Core)
		if err != nil {
			t.Fatal(err)
		}
		x.base, err = ssopg.NewProviderService(f.pool, x.config, f.auth(string(tenant), "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		x.base, err = x.base.ForOrganization(string(org))
		if err != nil {
			t.Fatal(err)
		}
		x.service = x.base
		checkPermission(f, org, "provider.view", authorization.Allow)
		checkPermission(f, org, "local.view", authorization.Allow)
		store.mu.Lock()
		warmEpoch = store.epoch
		entry, wire := store.entry, bytes.Clone(store.wire)
		store.mu.Unlock()
		actual, hit, err := store.projection.Read(f.ctx, entry, warmEpoch)
		if err != nil || !hit || len(wire) == 0 || !bytes.Equal(actual, wire) || store.hits.Load() == 0 {
			t.Fatal("pre-deletion native permission reads did not warm and reuse the actual Valkey role projection", err)
		}
	})
	x, f, c := fixture.x, fixture.x.f, fixture.deleted.Cascade
	for _, source := range []migrations.Source{
		ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 884, ValidationVersion: 885},
		ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 886, ValidationVersion: 887},
		ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 888, ValidationVersion: 889},
		ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 890, ValidationVersion: 891},
		ssopg.ProviderDeletionAuthorizationConsumerMigrationSource{Version: 892, ValidationVersion: 893},
		ssopg.ProviderDeletionSCIMConsumerMigrationSource{Version: 894, ValidationVersion: 895},
		ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 896, ValidationVersion: 897},
		ssopg.ProviderDeletionSSOConsumerMigrationSource{Version: 898, ValidationVersion: 899},
		ssopg.ProviderDeletionAuthorizationCacheConsumerMigrationSource{Version: 900, ValidationVersion: 901},
	} {
		installSAMLIDPStorage(t, f, source)
	}
	key := nativeSCIMOrganizationConsumerKey(t)
	selectService := func(base *ssopg.ProviderService, cache bool) *ssopg.ProviderService {
		t.Helper()
		service := nativeProviderDeletionService(t, base, false)
		service, err = service.WithProviderDeletionOrganizationConsumerApplication(ssopg.ProviderDeletionOrganizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}})
		if err != nil {
			t.Fatal(err)
		}
		service, err = service.WithProviderDeletionAuthorizationConsumerApplication(ssopg.ProviderDeletionAuthorizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}})
		if err != nil {
			t.Fatal(err)
		}
		if cache {
			service, err = service.WithProviderDeletionAuthorizationCacheApplication(ssopg.ProviderDeletionAuthorizationCacheAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}})
			if err != nil {
				t.Fatal(err)
			}
		}
		return service
	}
	service := selectService(x.base, true)
	retirer := reconstructProviderOrganizationRetirement(t, x, false)
	for revision := uint64(0); revision < 2; revision++ {
		result, err := retirer.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, c.CascadeID, c.Generation, revision, "")
		if err != nil || result.Command.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("retire actual provider-only role links before signed owner acknowledgements", err)
		}
	}
	org, err := service.ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, "")
	if err != nil || !org.Acknowledgement.Valid() {
		t.Fatal(err)
	}
	authorizationProof, err := service.ApplyProviderDeletionAuthorizationAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, "")
	if err != nil || !authorizationProof.Acknowledgement.Valid() {
		t.Fatal(err)
	}
	preserved := authorizationCacheNativePreserved(t, fixture)
	store.mu.Lock()
	oldEntry, oldWire := store.entry, bytes.Clone(store.wire)
	store.mu.Unlock()
	store.loseNext.Store(true)
	lostAdvance, err := service.ApplyProviderDeletionAuthorizationCacheAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, "")
	if err == nil || !store.lost.Load() || lostAdvance.Acknowledgement.Valid() || lostAdvance.Command.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("lost reply from actual Valkey Advance must withhold signed cache completion", err)
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='pending' AND applied_command_id IS NULL AND applied_at IS NULL FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='authorization/valkey'`, nativeSAMLRetirementIDBytes(t, string(c.CascadeID))).Scan(&pending); err != nil || !pending || authorizationCacheNativePreserved(t, fixture) != preserved {
		t.Fatal("unknown Valkey effect applied the cache consumer or changed held native history", err)
	}
	if payload, hit, err := store.projection.Read(f.ctx, oldEntry, warmEpoch); err != nil || hit || payload != nil {
		t.Fatal("actual advanced Valkey floor still admitted the old native role projection", err)
	}
	if written, err := store.projection.Write(f.ctx, oldEntry, warmEpoch, oldWire, time.Second); err != nil || written {
		t.Fatal("late old-epoch fill restored pre-deletion provider authority", err)
	}
	checkPermission(f, x.proof.OrganizationID, "provider.view", authorization.Deny)
	checkPermission(f, x.proof.OrganizationID, "local.view", authorization.Allow)
	var failed identity.CommandID
	if lostAdvance.Command.Binding.CommandID != "" {
		if lostAdvance.Command.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("external Advance failure must prove noncommit before a native successor is selected")
		}
		failed = lostAdvance.Command.Binding.CommandID
	}
	reconstruct := func(poolConfig ssopg.ProviderServiceConfig, loss bool) (*ssopg.ProviderService, *providerCommitFault) {
		t.Helper()
		pool := f.pool
		var fault *providerCommitFault
		if loss {
			pool, fault = providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
		}
		base, err := ssopg.NewProviderService(pool, poolConfig, f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		base, err = base.ForOrganization(string(x.proof.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		return selectService(base, true), fault
	}
	lossy, fault := reconstruct(x.config, true)
	lost, err := lossy.ApplyProviderDeletionAuthorizationCacheAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, failed)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Acknowledgement.Valid() {
		t.Fatal("actual PostgreSQL COMMIT reply loss disclosed provisional cache acknowledgement", err)
	}
	fresh, _ := reconstruct(x.config, false)
	result, err := fresh.ApplyProviderDeletionAuthorizationCacheAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, failed)
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Binding != lost.Command.Binding || !result.Acknowledgement.Valid() {
		t.Fatal("fresh native service failed to recover the original signed cache application", err)
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		t.Fatal(err)
	}
	current, err := repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: x.proof.TenantID, OrganizationID: x.proof.OrganizationID})
	if err != nil || current.Version <= warmEpoch {
		t.Fatal("cache proof requires current primary authority after the original live epoch", err)
	}
	record := verified.Record()
	if record.ConsumerID != "authorization/valkey" || record.CascadeID != identity.CascadeID(c.CascadeID) || record.Generation != c.Generation || record.ContractVersion != 1 || record.EventID != authorizationProof.Acknowledgement.Record().EventID || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != current.Version || record.MutationVersion != current.Version || record.EvidenceKeyVersion != 7 {
		t.Fatal("cache proof must bind the original trigger and confirmed organization epoch, not retirement revision")
	}
	var originalRow []byte
	var retained bool
	wantContract := sha256.Sum256([]byte("fixture-contract-authorization/valkey"))
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(u),contract_version=1 AND contract_fingerprint=$2
 AND EXISTS(SELECT 1 FROM jsonb_each_text(to_jsonb(u)) e WHERE e.value=$3)
 FROM sso_providers.provider_deletion_consumers u WHERE cascade_id=$1 AND consumer_id='authorization/valkey'`, nativeSAMLRetirementIDBytes(t, string(c.CascadeID)), wantContract[:], "\\x"+hex.EncodeToString(wire)).Scan(&originalRow, &retained); err != nil || !retained {
		t.Fatal("exact cache consumer did not retain its frozen contract and original public signed wire", err)
	}
	for range 2 {
		replayService, _ := reconstruct(x.config, false)
		replay, err := replayService.ApplyProviderDeletionAuthorizationCacheAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, failed)
		replayed, wireErr := replay.Acknowledgement.MarshalBinary()
		if err != nil || wireErr != nil || !reflect.DeepEqual(replay, result) || !bytes.Equal(replayed, wire) {
			t.Fatal("same-projection reconstructed replay changed original native proof", err, wireErr)
		}
	}
	otherStore := authorizationCacheNativeProjection(t, client, x.proof.TenantID, x.proof.OrganizationID)
	otherRepository, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second}, organizationpg.ProviderRoleProjectionConfig{TenantID: x.proof.TenantID, OrganizationID: x.proof.OrganizationID, Store: otherStore, Envelope: x.config.Envelope, KeyReference: x.config.KeyReference})
	if err != nil {
		t.Fatal(err)
	}
	originalDigest, digestErr := store.LifecycleProjectionDigest()
	otherDigest, otherErr := otherStore.LifecycleProjectionDigest()
	if digestErr != nil || otherErr != nil || originalDigest == otherDigest {
		t.Fatal("different actual Valkey scopes did not retain distinct projection identities", digestErr, otherErr)
	}
	otherConfig := x.config
	otherConfig.Organizations = otherRepository
	otherService, _ := reconstruct(otherConfig, false)
	foreign, err := otherService.ApplyProviderDeletionAuthorizationCacheAcknowledgement(f.ctx, fixture.provider, c.CascadeID, c.Generation, failed)
	if err == nil || foreign.Acknowledgement.Valid() || foreign.Command.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a different actual Valkey projection reused the original cache proof", err)
	}
	if authorizationCacheNativePreserved(t, fixture) != preserved {
		t.Fatal("cache-only application changed owner proofs, retained roles, holds or aggregate state")
	}
	var applied, held, once bool
	var finalRow []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='authorization/valkey'),
 (SELECT state='pending' AND legal_hold FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND (SELECT count(*)=6 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id NOT IN ('organization','authorization','authorization/valkey')),
 (SELECT count(*)=1 FROM audit.identity_command_bindings WHERE command_id=$2)
 AND (SELECT count(*)=1 FROM public.identity_outbox_bindings WHERE command_id=$2),
 (SELECT to_jsonb(u) FROM sso_providers.provider_deletion_consumers u WHERE cascade_id=$1 AND consumer_id='authorization/valkey')`, nativeSAMLRetirementIDBytes(t, string(c.CascadeID)), nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID))).Scan(&applied, &held, &once, &finalRow); err != nil || !applied || !held || !once || !bytes.Equal(finalRow, originalRow) {
		t.Fatal("only the authorization cache row may apply; original legal hold and pending aggregate remain", err)
	}
	checkPermission(f, x.proof.OrganizationID, "provider.view", authorization.Deny)
	checkPermission(f, x.proof.OrganizationID, "local.view", authorization.Allow)
}
