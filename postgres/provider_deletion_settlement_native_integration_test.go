//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/stdlib"
	native "github.com/valkey-io/valkey-go"
)

// This composition uses genuinely empty, fenced native source inventories.
// Every checkpoint and all nine applications are produced by their public
// owners; no applied consumer, receipt, or exhaustion row is seeded here.
func TestNativeProviderDeletionSettlementRequiresNineOwnersAndRecoversOriginal(t *testing.T) {
	endpoint, address := os.Getenv("SESSION_VALKEY_ENDPOINT"), os.Getenv("SESSION_VALKEY_ADDRESS")
	caFile, passwordFile := os.Getenv("SESSION_VALKEY_CA_FILE"), os.Getenv("SESSION_VALKEY_PASSWORD_FILE")
	if endpoint == "" && address == "" && caFile == "" && passwordFile == "" {
		t.Skip("optional native TLS Valkey fixture unavailable: SESSION_VALKEY_* is unset; terminal composition remains unverified")
	}
	if endpoint == "" || address == "" || caFile == "" || passwordFile == "" {
		t.Fatal("partial native TLS Valkey fixture configuration")
	}
	host, _, err := net.SplitHostPort(address)
	parsed, parseErr := url.Parse(endpoint)
	loopback := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	if err != nil || !loopback || parseErr != nil || parsed.Scheme != "rediss" || parsed.Host != address {
		t.Fatal("terminal acceptance requires one explicit loopback TLS Valkey endpoint")
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal("read explicit fixture CA")
	}
	credential, err := os.ReadFile(passwordFile)
	if err != nil {
		t.Fatal("read explicit fixture password")
	}
	defer clear(credential)
	password := bytes.TrimSuffix(credential, []byte("\n"))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid explicit fixture CA")
	}
	client, err := native.NewClient(native.ClientOption{InitAddress: []string{address}, Username: "default", Password: string(password),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: host, RootCAs: roots}, PipelineMultiplex: -1})
	if err != nil {
		t.Fatal("compose actual TLS authorization projection transport", err)
	}
	t.Cleanup(client.Close)
	x := newOIDCCredentialRetirementFixture(t)
	f, org := x.f, organization.ID(x.request.CredentialReference.Context().OrganizationID)
	installNativeProviderSettlementHistory(t, f)
	projection := authorizationCacheNativeProjection(t, client, "org-test-basic", org)
	repository, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second},
		organizationpg.ProviderRoleProjectionConfig{TenantID: "org-test-basic", OrganizationID: org, Store: projection, Envelope: x.config.Envelope, KeyReference: x.config.KeyReference})
	if err != nil {
		t.Fatal(err)
	}
	x.config.Organizations = repository
	codec, err := session.NewEncryptedCacheCodec(f.sessions, x.config.Envelope, session.EncryptedCacheConfig{
		Issuer: "terminal-native", Environment: "integration", DeploymentEpoch: 1, KeyReference: x.config.KeyReference, MaximumAge: 20 * time.Second, MaximumBytes: 32768})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := sessionvalkey.NewSecret(password)
	if err != nil {
		t.Fatal(err)
	}
	namespaceKey, err := sessionvalkey.NewSecret(bytes.Repeat([]byte{0xd1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cache, err := sessionvalkey.New(f.ctx, sessionvalkey.Config{Profile: "positive-cache", Topology: "standalone", Endpoint: endpoint,
		Username: "default", Password: secret, Namespace: "terminal-" + string(commandID(t)), NamespaceKey: namespaceKey,
		TrustPEM: ca, DeploymentEpoch: 1, LookupKeys: []session.DigestKey{f.key}, MaximumDuration: 2 * time.Second,
		CacheTimeout: 350 * time.Millisecond, MaximumConcurrent: 2, MaximumScopes: 4, MaximumPayloadBytes: 32768}, codec, x.config.Clock)
	if err != nil {
		t.Fatal("compose actual TLS session projection", err)
	}
	t.Cleanup(cache.Close)
	login := nativeProviderSettlementLogin(t, x)
	key := nativeSCIMOrganizationConsumerKey(t)
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
	compose := func(pool *database.Pool, deny bool) *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(pool, x.config, f.auth("org-test-basic", "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		base, err = base.ForOrganization(string(org))
		if err != nil {
			t.Fatal(err)
		}
		selected := nativeProviderDeletionService(t, base, deny)
		for _, option := range []func(*ssopg.ProviderService) (*ssopg.ProviderService, error){
			(*ssopg.ProviderService).WithProviderDeletionSessionSourceManifest,
			(*ssopg.ProviderService).WithProviderDeletionSessionSettlement,
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionSessionAcknowledgement(ssopg.ProviderDeletionSessionAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			(*ssopg.ProviderService).WithProviderDeletionSessionConsumerApplication,
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionSessionCacheInvalidation(cache)
			},
			(*ssopg.ProviderService).WithProviderDeletionSessionCacheConsumerApplication,
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionAuditAcknowledgement(ssopg.ProviderDeletionAuditAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			(*ssopg.ProviderService).WithProviderDeletionAuditConsumerApplication,
			(*ssopg.ProviderService).WithProviderDeletionOrganizationRetirement,
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionOrganizationConsumerApplication(ssopg.ProviderDeletionOrganizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionAuthorizationConsumerApplication(ssopg.ProviderDeletionAuthorizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionAuthorizationCacheApplication(ssopg.ProviderDeletionAuthorizationCacheAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionSCIMRetirement(scimpg.ManagedConnectionServiceConfig{Sessions: f.sessions, Authorization: fixturePolicy{}, PolicyVersion: 1, MaximumDuration: time.Second, CursorKey: [32]byte{0xd2}, Limits: scim.DefaultLimits()})
			},
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionSCIMConsumerApplication(ssopg.ProviderDeletionSCIMAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionSCIMOrganizationConsumerApplication(ssopg.ProviderDeletionSCIMAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
				return s.WithProviderDeletionSSOOIDCAcknowledgement(ssopg.ProviderDeletionSSOAcknowledgementConfig{CurrentKeyVersion: 7, Keys: keys})
			},
			(*ssopg.ProviderService).WithProviderDeletionSettlement,
		} {
			selected, err = option(selected)
			if err != nil {
				t.Fatal("compose real terminal owner dependencies", err)
			}
		}
		return selected
	}
	service := compose(f.pool, false)
	request := sso.ProviderDeleteRequest{ProviderID: string(x.provider), ExpectedVersion: 2}
	deleted, err := service.ProviderDelete(f.ctx, request)
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit one never-enabled first-credential OIDC deletion with the original SP source manifest", err)
	}
	c := deleted.Cascade
	raw := nativeSAMLRetirementIDBytes(t, string(c.CascadeID))
	manifest, err := service.ObserveProviderDeletionSessionSourceManifest(f.ctx, x.provider, c.CascadeID, c.Generation)
	if err != nil || !manifest.SP || manifest.IDP {
		t.Fatal("never-enabled OIDC must retain exactly its genuine SP source requirement", err)
	}
	assertPending := func(applied int) {
		t.Helper()
		var valid bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT state='pending' AND aggregate_version=3 AND NOT legal_hold FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND (SELECT NOT enabled AND metadata_version=3 AND NOT deletion_legal_hold FROM sso_providers.providers WHERE provider_id=$2)
 AND (SELECT count(*)=9 AND count(*) FILTER(WHERE state='applied')=$3 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`, raw, string(x.provider), applied).Scan(&valid); err != nil || !valid {
			t.Fatal("owner application altered original admission or prematurely closed the aggregate", err)
		}
	}
	assertPending(0)
	// Real scope refusal is checked before any owner has acknowledged.
	wrong, err := service.SettleProviderDeletion(f.ctx, x.provider, organization.CascadeID(commandID(t)), c.Generation, 3, "")
	if err == nil || wrong.Cascade.Status == organization.CascadeDeleted || wrong.TerminalEventID != "" {
		t.Fatal("a foreign cascade disclosed terminal completion", err)
	}
	wrongProvider, err := service.SettleProviderDeletion(f.ctx, sso.ProviderID(commandID(t)), c.CascadeID, c.Generation, 3, "")
	if err == nil || wrongProvider.Cascade.Status == organization.CascadeDeleted || wrongProvider.TerminalEventID != "" {
		t.Fatal("a foreign provider disclosed terminal completion for the real cascade", err)
	}
	assertPending(0)
	sp, err := service.SettleProviderDeletionSessionBatch(f.ctx, x.provider, c.CascadeID, c.Generation, ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1, Login: login})
	if err != nil || !sp.Progress.Exhausted || sp.Progress.SettledCount != 0 || sp.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("close the actual empty protected SP prefix with its same-pool login owner", err)
	}
	if out, err := service.AcknowledgeProviderDeletionSession(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Receipt.Acknowledgement.Valid() {
		t.Fatal("session owner did not sign its real exhaustion receipt", err)
	}
	if out, err := service.ApplyProviderDeletionSessionAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || out.Command.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("apply only the actual signed session receipt", err)
	}
	if out, err := service.SettleProviderDeletionSessionCacheBatch(f.ctx, x.provider, c.CascadeID, c.Generation, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1}); err != nil || !out.Progress.Exhausted || out.Progress.InvalidatedCount != 0 || out.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("checkpoint the actual selected TLS session cache's empty target stream", err)
	}
	if out, err := service.ApplyProviderDeletionSessionCacheAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("apply the actual session cache owner proof", err)
	}
	if out, err := service.AcknowledgeProviderDeletionAudit(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("audit owner must acknowledge the original deleting command", err)
	}
	if out, err := service.ApplyProviderDeletionAuditAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || out.Command.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("apply the separately retained original audit receipt", err)
	}
	if out, err := service.RetireProviderOrganizationRoleLinks(f.ctx, x.provider, c.CascadeID, c.Generation, 0, ""); err != nil || !out.Batch.Exhausted || out.Command.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("retire the actual empty native role prefix and retain its terminal batch", err)
	}
	if out, err := service.ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("apply the organization owner's exact original terminal batch", err)
	}
	if out, err := service.ApplyProviderDeletionAuthorizationAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("apply the real native authorization owner proof", err)
	}
	if out, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}); err != nil || !out.Progress.Exhausted || out.Progress.SettledCount != 0 || !out.Acknowledgement.Valid() {
		t.Fatal("SCIM must produce its own guarded empty-inventory checkpoint and signed proof", err)
	}
	if out, err := service.ApplyProviderDeletionSCIMOrganizationAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("directory owner must prove both actual protected native grant tails empty", err)
	}
	rotation := x.rotation.Completion.Binding.CommandID
	retirement, err := service.RetireProviderOIDCCredential(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, "")
	if err != nil || retirement.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("retire the actual installed first-rotation credential", err)
	}
	if out, err := service.ApplyProviderDeletionSSOOIDCAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("apply SSO's native never-enabled OIDC custody proof", err)
	}
	assertPending(8)
	var failed identity.CommandID
	premature, err := service.SettleProviderDeletion(f.ctx, x.provider, c.CascadeID, c.Generation, 3, "")
	if err == nil || premature.Cascade.Status == organization.CascadeDeleted || premature.TerminalEventID != "" {
		t.Fatal("eight real owner acknowledgements cannot substitute for the ninth", err)
	}
	if premature.Command.Binding.CommandID != "" {
		if premature.Command.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("premature terminal attempt needs proved noncommit before a successor")
		}
		failed = premature.Command.Binding.CommandID
	}
	assertPending(8)
	if out, err := service.ApplyProviderDeletionAuthorizationCacheAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, ""); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("ninth owner must confirm the actual TLS policy projection epoch", err)
	}
	assertPending(9)
	// This changes only the current hold, not the immutable admitted snapshot.
	setOIDCCredentialRetirementHold(t, x, true)
	held, err := service.SettleProviderDeletion(f.ctx, x.provider, c.CascadeID, c.Generation, 3, failed)
	if err == nil || held.Cascade.Status == organization.CascadeDeleted || held.TerminalEventID != "" {
		t.Fatal("a current live hold must fence terminal completion after all nine owners", err)
	}
	if held.Command.Binding.CommandID != "" {
		if held.Command.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("held terminal attempt needs proved noncommit before a successor")
		}
		failed = held.Command.Binding.CommandID
	}
	setOIDCCredentialRetirementHold(t, x, false)
	assertPending(9)
	if out, err := compose(f.pool, true).SettleProviderDeletion(f.ctx, x.provider, c.CascadeID, c.Generation, 3, failed); err == nil || out.Cascade.Status == organization.CascadeDeleted || out.TerminalEventID != "" {
		t.Fatal("current policy must fence terminal disclosure and mutation", err)
	}
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_cascades")
	lost, err := compose(lossPool, false).SettleProviderDeletion(f.ctx, x.provider, c.CascadeID, c.Generation, 3, failed)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID || lost.Cascade.Status == organization.CascadeDeleted || lost.TerminalEventID != "" {
		t.Fatal("lost actual terminal COMMIT must withhold deleted status and terminal event identity", err)
	}
	result, err := compose(f.pool, false).SettleProviderDeletion(f.ctx, x.provider, c.CascadeID, c.Generation, 3, failed)
	if err != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Binding != lost.Command.Binding || result.Cascade.Validate() != nil || result.Cascade.Status != organization.CascadeDeleted || result.Cascade.CascadeID != c.CascadeID || result.Cascade.Generation != c.Generation || result.TerminalEventID == "" {
		t.Fatal("fresh exact reconstruction must recover the original committed terminal result", err)
	}
	for range 2 {
		replay, err := compose(f.pool, false).SettleProviderDeletion(f.ctx, x.provider, c.CascadeID, c.Generation, 3, failed)
		if err != nil || !reflect.DeepEqual(result, replay) {
			t.Fatal("terminal recovery must return the original native result byte-for-byte", err)
		}
	}
	deleteReplay, err := compose(f.pool, false).ProviderDelete(f.ctx, request)
	if err != nil || !reflect.DeepEqual(deleteReplay, deleted) || deleteReplay.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("terminal completion rewrote the original ProviderDelete pending result", err)
	}
	originalRotation, err := nativeCredentialService(t, x.base).ProviderCredentialsRotate(f.ctx, x.request)
	if err != nil || !reflect.DeepEqual(originalRotation, x.rotation) {
		t.Fatal("terminal completion changed the original rotation recovery", err)
	}
	var conserved bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT state='deleted' AND aggregate_version=3 AND NOT legal_hold FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND (SELECT NOT enabled AND metadata_version=3 AND deletion_cascade_id=$1 FROM sso_providers.providers WHERE provider_id=$2)
 AND (SELECT count(*)=9 AND bool_and(state='applied') FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='enterprise_provider.deletion_requested.v1')
 AND NOT EXISTS(SELECT 1 FROM sso_providers.credentials WHERE provider_id=$2)
 AND (SELECT count(*)=1 FROM sso_providers.credentials WHERE provider_id<>$2)
 AND (SELECT count(*)=2 FROM sso_providers.credential_effects)
 AND (SELECT count(*)=1 FROM audit.identity_command_bindings WHERE command_id=$3)
 AND (SELECT count(*)=1 FROM public.identity_outbox_bindings WHERE command_id=$3)`, raw, string(x.provider), nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID))).Scan(&conserved); err != nil || !conserved {
		t.Fatal("terminal replay duplicated effects, changed denial/admission history, or lost sibling installed custody", err)
	}
}

func installNativeProviderSettlementHistory(t *testing.T, f *orgFixture) {
	t.Helper()
	issued, err := (sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 1000}, Version: 1001}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	one, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 1000}, Version: 1002}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var history migrationList
	for _, source := range []migrations.Source{
		migrationList(issued[1:]), migrationList(one[len(one)-1:]),
		sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{Schema: "organization_sessions", Version: 1003, ValidationVersion: 1004, PreviousConstraint: "session_revocations_purpose_check"},
		sessionpg.SSOProviderDeletionAcknowledgementMigrationSource{Schema: "organization_sessions", Version: 1005},
		ssopg.LoginTransactionMigrationSource{Version: 1006},
		ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 1007},
		ssopg.ProviderDeletionSessionSourceManifestMigrationSource{Version: 1008},
		ssopg.ProviderDeletionSessionCacheProgressMigrationSource{Version: 1009},
		riskpg.DurableCounterMigrationSource{Schema: providerLoginRiskSchema, Version: 1010},
		organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 1020, ValidationVersion: 1021, IndexVersion: 1022},
		organizationpg.SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: 1023},
		scimpg.ManagedConnectionsMigrationSource{Base: scimpg.UsersMigrationSource{Base: scimpg.MigrationSource{Version: 1030}, Version: 1031}, Version: 1032},
		scimpg.SSOProviderConnectionAdmissionFenceMigrationSource{Version: 1033},
		scimpg.SSOProviderConnectionSettlementMigrationSource{Version: 1034},
		organizationpg.TeamMigrationSource{Version: 1040},
		organizationpg.TeamLifecycleMigrationSource{Version: 1041},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 1042},
		organizationpg.DirectoryMembershipMigrationSource{Version: 1043},
		organizationpg.SSOProviderDirectoryInventoryMigrationSource{MembershipGuardVersion: 1044, TeamGuardVersion: 1045, MembershipIndexVersion: 1046, TeamIndexVersion: 1047},
		ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 1050, ValidationVersion: 1051},
		ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 1052, ValidationVersion: 1053},
		ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 1054, ValidationVersion: 1055},
		ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 1056, ValidationVersion: 1057},
		ssopg.ProviderDeletionAuthorizationConsumerMigrationSource{Version: 1058, ValidationVersion: 1059},
		ssopg.ProviderDeletionSCIMConsumerMigrationSource{Version: 1060, ValidationVersion: 1061},
		ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 1062, ValidationVersion: 1063},
		ssopg.ProviderDeletionSSOConsumerMigrationSource{Version: 1064, ValidationVersion: 1065},
		ssopg.ProviderDeletionAuthorizationCacheConsumerMigrationSource{Version: 1066, ValidationVersion: 1067},
		ssopg.ProviderDeletionSettlementMigrationSource{Version: 1068, ValidationVersion: 1069},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatalf("load terminal owner migration %T: %v", source, err)
		}
		history = append(history, steps...)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	t.Cleanup(func() { _ = db.Close() })
	store, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	store, err = store.ForNamespace("sso_provider_native_terminal")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("install terminal owner history under its declared transaction modes", err)
	}
	installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 1070})
}

// The real login owner is composed on the same primary and tenant. Its static
// target stays disabled throughout this test; no browser flow or provider call
// is made merely to prove an empty native SP inventory.
func nativeProviderSettlementLogin(t *testing.T, x oidcCredentialRetirementFixture) *ssopg.ProviderLoginService {
	t.Helper()
	signing := bytes.Repeat([]byte{0xd3}, 32)
	signer, err := capability.NewHMACSHA256Signer("terminal-signing", signing)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signing)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example.test", ID: "terminal-signing", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	wall := func() time.Time { return time.Now().UTC() }
	router, err := ssopg.NewProviderRouter(x.f.pool, ssopg.ProviderRouterConfig{Clock: x.config.Clock, Envelope: x.config.Envelope,
		MaximumDuration: time.Second, Lifetime: time.Second, PolicyVersion: 1, MaximumProviders: 4})
	if err != nil {
		t.Fatal(err)
	}
	login, err := ssopg.NewProviderLoginService(router, ssopg.ProviderLoginConfig{
		TenantID: "org-test-basic", ActorID: "native-sso-login", Origin: "https://app.example.test", PolicyID: "sso-providers", GlobalAuthorityID: "organization-tests", ConfigurationID: "terminal-native-login",
		CallbackAllowlist: []string{"https://app.example.test/sso/complete"},
		Profiles:          []ssopg.StaticOIDCLoginProfile{{ProviderID: x.provider, OrganizationID: organization.ID(x.request.CredentialReference.Context().OrganizationID), Domain: "terminal.example.test", ClientID: "terminal-client", ProtocolRedirectURI: "https://identity.example.test/sso/callback", ProviderVersion: 2, CredentialGeneration: 1, MappingVersion: 1, Scopes: []string{"openid"}}},
		Session:           x.config.Session, FlowKeys: []session.DigestKey{x.f.key}, Coordinator: x.config.Coordinator, RequestKeys: x.config.RequestKeys,
		Risk:                  providerLoginAdmission(t, providerEnableFixture{f: x.f, proof: organization.DomainProof{TenantID: "org-test-basic"}}),
		Capability:            capabilitypg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.example.test", Signer: signer, Resolver: keys, Clock: wall, Limits: capability.DefaultLimits()}, Audience: "identity", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {0xd4}}, PreparationTimeout: time.Second},
		CapabilityPreparation: capabilitypg.IssuancePreparationConfig{Deployment: "terminal-native", ActiveEnvelopeKey: "checkpoint", EnvelopeKeys: map[string][]byte{"checkpoint": bytes.Repeat([]byte{0xd5}, 32)}, VerificationKeys: []capabilitypg.PreparationVerificationKey{{ID: "terminal-signing", HMAC: signing}}, Clock: wall},
		Envelope:              x.config.Envelope, KeyReference: x.config.KeyReference, StateKeys: map[uint32][32]byte{1: {0xd6}}, CurrentStateKey: 1,
		PKCEKeys: map[uint32][32]byte{1: {0xd7}}, CurrentPKCEKey: 1, AuditRetentionPolicyVersion: 1, StateLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal("compose genuine disabled-target login owner", err)
	}
	return login
}
