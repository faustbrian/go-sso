//go:build integration

package postgres_test

import (
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const nativeOAuth2SnapshotRole organization.ID = "native-enterprise-oauth2-reader"
const nativeOAuth2SnapshotContract = "enterprise-complete-role-response-v1"

// Only this selected synthetic issuer needs mutable responses for subsequent
// original browser transactions. Existing ordinary/JIT issuer branches stay fixed.
type nativeOAuth2RoleSnapshotIssuer struct {
	mu          sync.Mutex
	challenge   string
	observation string
}

func (s *nativeOAuth2RoleSnapshotIssuer) expectedChallenge() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.challenge
}

func (s *nativeOAuth2RoleSnapshotIssuer) identity() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	claims := map[string]any{"stable_id": nativeOAuth2JourneySubject, "role_snapshot_at": time.Now().UTC().Unix()}
	switch s.observation {
	case "grant":
		claims["project_view"] = true
	case "withdraw":
		claims["project_view"] = false
	case "null":
		claims["project_view"] = nil
	case "string":
		claims["project_view"] = "true"
	case "malformed":
		claims["project_view"] = []any{true}
	case "missing":
	default:
		panic("unknown synthetic role observation")
	}
	return claims
}

func nativeOAuth2RoleSnapshotProof(t *testing.T) sso.IdentityProofPolicy {
	t.Helper()
	snapshot, err := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
		EndpointContractID: nativeOAuth2SnapshotContract, SnapshotClaim: "role_snapshot_at", MaximumAge: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: nativeOAuth2JourneyIssuer,
		SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified, RoleSnapshot: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func nativeOAuth2RoleSnapshotMapping(t *testing.T, x providerOAuthLoginStartFixture) ssopg.StaticOAuth2RoleSnapshotMapping {
	t.Helper()
	request := providerOAuthRegistrationRequest(t, string(x.profile.OrganizationID))
	return ssopg.StaticOAuth2RoleSnapshotMapping{OrganizationID: x.profile.OrganizationID, ProviderID: x.profile.ProviderID,
		Mapping: request.Mapping, IdentityProof: nativeOAuth2RoleSnapshotProof(t),
		Rules: []ssopg.StaticOAuth2RoleRule{{ClaimName: "project_view", RoleID: nativeOAuth2SnapshotRole}}}
}

func installNativeOAuth2RoleSnapshotHistory(t *testing.T, f *orgFixture) {
	t.Helper()
	history := append(migrationList(nil), f.history...)
	for _, source := range []migrations.Source{
		organizationpg.DynamicRoleMigrationSource{Version: 355},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 356},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 357},
		ssopg.ProviderRoleSourceMigrationSource{Version: 358},
		organizationpg.ProviderRoleSnapshotMigrationSource{Version: 359, ValidationVersion: 360},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, steps...)
	}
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
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("install/replay selected OAuth2 role history after immutable callback prefix", err)
		}
	}
	f.history = history
}

func newNativeOAuth2RoleSnapshotAttempt(t *testing.T, x nativeOAuth2JourneyFixture, observation string) ssopg.ProviderOAuth2LoginCallbackRequest {
	t.Helper()
	browser, _ := issueProviderOAuthLoginBrowser(t, x.start.providerLoginStartFixture)
	request := x.start.request
	request.CommandID = commandID(t)
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(string(request.CommandID)))
	if err != nil {
		t.Fatal(err)
	}
	started, err := x.start.service.SigninStartOAuth2(x.start.enable.f.ctx, request, browser)
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit subsequent original OAuth2 authorization", err)
	}
	x.roleSnapshot.mu.Lock()
	x.roleSnapshot.challenge, x.roleSnapshot.observation = started.RedirectURI.Query().Get("code_challenge"), observation
	x.roleSnapshot.mu.Unlock()
	query := url.Values{"code": {nativeOAuth2JourneyCode}, "state": {started.RedirectURI.Query().Get("state")}, "iss": {nativeOAuth2JourneyIssuer}}
	return ssopg.ProviderOAuth2LoginCallbackRequest{RawQuery: query.Encode(), Browser: browser, ReceivedRedirectURI: x.start.profile.ProtocolRedirectURI}
}

type nativeOAuth2RoleSnapshotState struct {
	grant, organizationVersion, memberVersion, authorizationVersion string
	sessions, tokens, events                                        int
}

func nativeOAuth2RoleSnapshotRead(t *testing.T, x nativeOAuth2JourneyFixture) nativeOAuth2RoleSnapshotState {
	t.Helper()
	f := x.start.enable.f
	var got nativeOAuth2RoleSnapshotState
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
COALESCE((SELECT to_jsonb(g)::text FROM organization.provider_role_grants g WHERE g.tenant_id=m.tenant_id AND g.organization_id=m.organization_id AND g.user_id=m.user_id AND g.provider_id=$3),''),
o.version::text,m.version::text,m.authorization_version::text,
(SELECT count(*) FROM organization_sessions.sessions WHERE tenant_id=$1 AND user_id='owner'),
(SELECT count(*) FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND provider_id=$3),
(SELECT count(*) FROM public.outbox_messages WHERE topic='session.created.v1')
FROM organization.memberships m JOIN organization.organizations o USING(tenant_id,organization_id)
WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id='owner'`,
		string(x.start.config.TenantID), string(x.start.profile.OrganizationID), string(x.start.profile.ProviderID)).Scan(
		&got.grant, &got.organizationVersion, &got.memberVersion, &got.authorizationVersion, &got.sessions, &got.tokens, &got.events)
	if err != nil {
		t.Fatal("observe original member role/session/vault transaction", err)
	}
	return got
}

func assertNativeOAuth2SnapshotPermission(t *testing.T, x nativeOAuth2JourneyFixture, want authorization.Outcome) {
	t.Helper()
	f := x.start.enable.f
	reader, err := organizationpg.NewRepositoryWithProviderRoleGrants(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewService(f.sessions, reader, fixturePolicy{}, f.configuration.Core)
	if err != nil {
		t.Fatal(err)
	}
	auth := f.auth(string(x.start.config.TenantID), "owner")
	view, err := f.service.Get(f.ctx, organization.ReadRequest{Authentication: auth, OrganizationID: x.start.profile.OrganizationID, CorrelationID: "oauth2-role-check"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.CheckPermission(f.ctx, organization.PermissionCheckRequest{Authentication: auth,
		OrganizationID: view.Organization.ID, OrganizationVersion: view.Organization.Version,
		Action: "project.view", ResourceType: "project", ResourceID: "one", CorrelationID: "oauth2-role-check"})
	if err != nil || got.Outcome != want {
		t.Fatalf("current permission=%v, want=%v: %v", got.Outcome, want, err)
	}
}

func TestNativeOAuth2RoleSnapshotCommitsGrantWithdrawalReplayAndRollback(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "role-snapshot")
	f := x.start.enable.f
	assertNativeOAuth2SnapshotPermission(t, x, authorization.Deny)
	before := nativeOAuth2RoleSnapshotRead(t, x)
	granted, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || granted.Completion.Outcome != identity.CommitOutcomeCommitted || granted.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 1 || x.identities.Load() != 1 {
		t.Fatalf("original selected OAuth2 role callback failed: %v outcome=%v issuance=%v posts=%d identities=%d", err, granted.Completion.Outcome, granted.Issuance.CommitOutcome, x.posts.Load(), x.identities.Load())
	}
	assertNativeOAuth2SnapshotPermission(t, x, authorization.Allow)
	after := nativeOAuth2RoleSnapshotRead(t, x)
	if after.organizationVersion == before.organizationVersion || after.memberVersion != before.memberVersion || after.authorizationVersion == before.authorizationVersion || after.sessions != before.sessions+1 || after.tokens != before.tokens+1 || after.events != before.events+1 {
		t.Fatal("role grant did not share exactly the original member/session/vault transaction")
	}
	var exact bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT g.provider_generation=s.generation AND g.mapping_version=s.mapping_version
AND g.organization_member_version=m.version AND g.role_ids=ARRAY[$4::text]
AND g.evidence_kind='oauth2-provider-role-snapshot' AND g.assertion_issued_at IS NULL
AND g.snapshot_contract_id=$5 AND g.snapshot_policy_version=1 AND g.snapshot_at IS NOT NULL
FROM organization.provider_role_grants g JOIN organization.provider_role_sources s USING(tenant_id,organization_id,provider_id)
JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.provider_id=$3 AND g.user_id='owner'`,
		string(x.start.config.TenantID), string(x.start.profile.OrganizationID), string(x.start.profile.ProviderID), string(nativeOAuth2SnapshotRole), nativeOAuth2SnapshotContract).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("grant lost exact member/source generation or relabelled endpoint time as issuer evidence", err)
	}
	bearer, err := granted.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := granted.CSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertNativeOAuth2JourneyCommit(t, x, granted, bearer, csrf)
	replayed, _ := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	assertNativeOAuth2JourneyNoDisclosure(t, replayed)
	if nativeOAuth2RoleSnapshotRead(t, x) != after || x.posts.Load() != 1 || x.identities.Load() != 1 {
		t.Fatal("original command replay repeated exchange, role or child effects")
	}
	retainedRequest := newNativeOAuth2RoleSnapshotAttempt(t, x, "grant")
	retained, err := x.completion.SigninCallbackOAuth2(f.ctx, retainedRequest)
	if err != nil || retained.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || nativeOAuth2RoleSnapshotRead(t, x).organizationVersion != after.organizationVersion {
		t.Fatal("unchanged endpoint role set advanced organization authority", err)
	}
	withdrawal := newNativeOAuth2RoleSnapshotAttempt(t, x, "withdraw")
	withdrawn, err := x.completion.SigninCallbackOAuth2(f.ctx, withdrawal)
	if err != nil || withdrawn.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 3 || x.identities.Load() != 3 {
		t.Fatal("explicit false did not commit provider-only withdrawal and original session", err)
	}
	assertNativeOAuth2SnapshotPermission(t, x, authorization.Deny)
	var roleCount int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT cardinality(role_ids) FROM organization.provider_role_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND user_id='owner'`, string(x.start.config.TenantID), string(x.start.profile.OrganizationID), string(x.start.profile.ProviderID)).Scan(&roleCount); err != nil || roleCount != 0 {
		t.Fatal("withdrawal erased its checkpoint or retained a role", err)
	}
	rollback := newNativeOAuth2RoleSnapshotAttempt(t, x, "grant")
	beforeRollback := nativeOAuth2RoleSnapshotRead(t, x)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE SEQUENCE sso_providers.oauth2_role_outbox_attempt;
CREATE FUNCTION sso_providers.reject_oauth2_role_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.topic='session.created.v1' THEN
  PERFORM nextval('sso_providers.oauth2_role_outbox_attempt');
  RAISE EXCEPTION 'controlled OAuth2 role rollback';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reject_oauth2_role_outbox BEFORE INSERT ON outbox_messages FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_oauth2_role_outbox()`); err != nil {
		t.Fatal(err)
	}
	failed, err := x.completion.SigninCallbackOAuth2(f.ctx, rollback)
	assertNativeOAuth2JourneyNoDisclosure(t, failed)
	if err == nil || failed.Completion.Outcome != identity.CommitOutcomeNotCommitted || nativeOAuth2RoleSnapshotRead(t, x) != beforeRollback || x.posts.Load() != 4 {
		t.Fatal("late outbox failure escaped with role/member/session/vault effects", err)
	}
	var reached bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT is_called FROM sso_providers.oauth2_role_outbox_attempt`).Scan(&reached); err != nil || !reached {
		t.Fatal("rollback test never reached the later original outbox owner", err)
	}
	assertNativeOAuth2SnapshotPermission(t, x, authorization.Deny)
}

func TestNativeOAuth2RoleSnapshotIncompleteObservationsPreserveGrant(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "role-snapshot")
	f := x.start.enable.f
	if got, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request); err != nil || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish selected provider grant", err)
	}
	for _, observation := range []string{"missing", "null", "string"} {
		t.Run(observation, func(t *testing.T) {
			request := newNativeOAuth2RoleSnapshotAttempt(t, x, observation)
			before := nativeOAuth2RoleSnapshotRead(t, x)
			posts, reads := x.posts.Load(), x.identities.Load()
			got, err := x.completion.SigninCallbackOAuth2(f.ctx, request)
			assertNativeOAuth2JourneyNoDisclosure(t, got)
			if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome != identity.CommitOutcomeNotCommitted || nativeOAuth2RoleSnapshotRead(t, x) != before || x.posts.Load() != posts+1 || x.identities.Load() != reads+1 {
				t.Fatalf("incomplete role observation was not a known effect-free denial: %v outcome=%v", err, got.Completion.Outcome)
			}
			replayed, err := x.completion.SigninCallbackOAuth2(f.ctx, request)
			assertNativeOAuth2JourneyNoDisclosure(t, replayed)
			if !errors.Is(err, sso.ErrForbidden) || nativeOAuth2RoleSnapshotRead(t, x) != before || x.posts.Load() != posts+1 || x.identities.Load() != reads+1 {
				t.Fatal("known denial replay lost classification or repeated provider/child effects", err)
			}
		})
	}
	assertNativeOAuth2SnapshotPermission(t, x, authorization.Allow)
}

func TestNativeOAuth2RoleSnapshotUnselectedAndMalformedFailClosed(t *testing.T) {
	for _, mode := range []string{"role-snapshot-disabled", "role-snapshot"} {
		t.Run(mode, func(t *testing.T) {
			x := newNativeOAuth2JourneyFixture(t, mode)
			request := x.request
			if mode == "role-snapshot" {
				request = newNativeOAuth2RoleSnapshotAttempt(t, x, "malformed")
			}
			before := nativeOAuth2RoleSnapshotRead(t, x)
			got, err := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, request)
			assertNativeOAuth2JourneyNoDisclosure(t, got)
			if err == nil || got.Completion.Outcome == identity.CommitOutcomeCommitted || nativeOAuth2RoleSnapshotRead(t, x) != before {
				t.Fatal("unselected or unsupported wire shape committed a role/session", err)
			}
			if mode == "role-snapshot-disabled" && (x.posts.Load() != 0 || x.identities.Load() != 0) {
				t.Fatal("unselected proof initiated a provider operation")
			}
		})
	}
}
