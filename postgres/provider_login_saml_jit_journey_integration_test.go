//go:build integration

package postgres_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-clock"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const nativeSAMLJITMailbox = "new-saml-member@example.com"

type nativeSAMLJITFixture struct {
	callback   *nativeSAMLCallbackFixture
	signed     nativeSAMLRoleJourneyFixture
	config     ssopg.ProviderSAMLLoginJITConfig
	unselected *ssopg.ProviderSAMLLoginCompletionService
}

func newNativeSAMLJITFixture(t *testing.T) nativeSAMLJITFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 3, SubjectClaim: "name_id", EmailClaim: "work_mail", VerifiedEmailClaim: "work_mail_verified"})
	if err != nil {
		t.Fatal(err)
	}
	activation := newProviderSAMLActivationFixtureWithMapping(t, discoveryFixtureTenant, nil, &mapping, der)
	start := newSAMLStartFixtureWithActivation(t, activation, nil)
	installNativeSAMLCallbackHistory(t, start.start.enable.f)
	callback := newNativeSAMLCallbackFixtureOnInstalledHistory(t, start)
	installNativeSAMLJITMigrations(t, start.start.enable.f)
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 254})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 254, Canonicalization: normalization, PreserveDisplay: true})
	if err != nil {
		t.Fatal(err)
	}
	profile := start.profiles[0]
	config := ssopg.ProviderSAMLLoginJITConfig{Address: parser, Directory: kernel.SSOSAMLJITDomainConfig{ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {0xd1}}}, ClockSkew: time.Second,
		Profiles: []ssopg.StaticSAMLJITPolicy{{OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID, Version: 1, MappingVersion: profile.MappingVersion, MembershipVersion: 1, MaximumMembers: 100, MaximumPerUser: 100}}}
	x := nativeSAMLJITFixture{callback: callback, signed: nativeSAMLRoleJourneyFixture{callback: callback, key: key}, config: config, unselected: callback.completion}
	callback.completion, err = callback.completion.WithJIT(config)
	if err != nil {
		t.Fatal("select original native SP-only SAML first-login JIT", err)
	}
	callback.request.SAMLResponse = x.response(t, nativeSAMLJITMailbox, "true")
	return x
}

func (x nativeSAMLJITFixture) response(t *testing.T, mailbox, verification string) string {
	t.Helper()
	attributes := `<a:Attribute Name="work_mail"><a:AttributeValue>` + mailbox + `</a:AttributeValue></a:Attribute>`
	if verification != "" {
		attributes += `<a:Attribute Name="work_mail_verified"><a:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:boolean">` + verification + `</a:AttributeValue></a:Attribute>`
	}
	return x.signed.signedResponse(t, attributes)
}

func installNativeSAMLJITMigrations(t *testing.T, f *orgFixture) {
	t.Helper()
	retirement := kernel.IdentifierMutationMigrationSource{Base: f.history, Version: 400}
	normalization := kernel.IdentifierNormalizationMigrationSource{Base: retirement, Version: 401}
	subject := kernel.SSOOIDCSubjectAvailabilityMigrationSource{Base: normalization, Version: 402}
	oidc := mfapg.SSOOIDCJITFactorMigrationSource{Base: subject, Version: 403, ValidationVersion: 404, IndexVersion: 405}
	oauth := mfapg.SSOOAuth2JITFactorMigrationSource{Base: oidc, Version: 406, ValidationVersion: 407, IndexVersion: 408}
	history, err := (mfapg.SSOSAMLJITFactorMigrationSource{Base: oauth, Version: 409, ValidationVersion: 410, IndexVersion: 411}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	configuration.Database = f.database
	db := stdlib.OpenDB(*configuration)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(history), backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("install/replay published SAML JIT prerequisites", err)
		}
	}
	f.history = append(migrationList(nil), history...)
}

func nativeSAMLJITCounts(t *testing.T, x nativeSAMLJITFixture) nativeJITCounts {
	t.Helper()
	f, profile := x.callback.start.start.enable.f, x.callback.start.profiles[0]
	var counts nativeJITCounts
	var version, credential string
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.accounts WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.account_credentials WHERE tenant_id=$1),
 (SELECT count(*) FROM organization.memberships WHERE tenant_id=$1),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id=$1),
 (SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1),
 (SELECT count(*) FROM organization_sessions.sessions WHERE tenant_id=$1),
 (SELECT count(*) FROM organization_sessions.families WHERE tenant_id=$1),
 (SELECT count(*) FROM organization_sessions.session_issuances WHERE tenant_id=$1),
 owner_count,member_count,version::text,credential_version::text
 FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(x.callback.start.start.config.TenantID), string(profile.OrganizationID)).Scan(
		&counts.users, &counts.identifiers, &counts.accounts, &counts.credentials, &counts.associations, &counts.members, &counts.factors, &counts.policies, &counts.sessions, &counts.families, &counts.issuances, &counts.owners, &counts.memberCount, &version, &credential)
	if err != nil {
		t.Fatal(err)
	}
	counts.organizationVersion, err = strconv.ParseUint(version, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	counts.credentialVersion, err = strconv.ParseUint(credential, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestNativeSAMLJITCallbackCommitsProvisionedUserMembershipSessionAndReplayOnce(t *testing.T) {
	x := newNativeSAMLJITFixture(t)
	f := x.callback.start.start.enable.f
	before, effects := nativeSAMLJITCounts(t, x), nativeSAMLCallbackSuccessCounts(t, x.callback)
	got, err := x.callback.completion.SigninCallback(f.ctx, x.callback.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed || x.callback.calls != 0 {
		t.Fatal("genuine signed SAML first login did not commit through original owner", got.Completion.Outcome, err)
	}
	spec, err := got.Issuance.Session.Bindings()
	if err != nil || spec.UserID == "" || spec.UserID == "owner" || spec.Authentication.Proof.Method != "sso-saml" ||
		spec.TenantID != x.callback.start.start.config.TenantID || spec.Remember != x.callback.start.start.originalFlow.Intent.Remember || got.RedirectURI != x.callback.start.request.SuccessCallback.String() {
		t.Fatal("SAML first login lost prospective identity or original intent", err)
	}
	after := nativeSAMLJITCounts(t, x)
	if after.users != before.users+1 || after.identifiers != before.identifiers+1 || after.accounts != before.accounts+1 || after.credentials != before.credentials+1 ||
		after.associations != before.associations+1 || after.members != before.members+1 || after.factors != before.factors+1 || after.policies != before.policies+2 ||
		after.sessions != before.sessions+1 || after.families != before.families+1 || after.issuances != before.issuances+1 || after.memberCount != before.memberCount+1 ||
		after.organizationVersion != before.organizationVersion+1 || after.credentialVersion != before.credentialVersion || after.owners != before.owners {
		t.Fatalf("SAML first login did not conserve exactly one ordinary graph: before=%+v after=%+v", before, after)
	}
	profile := x.callback.start.profiles[0]
	provider, err := ssopg.SSOSAMLAccountProviderNamespace(profile.OrganizationID, profile.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	var exact bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM identity.accounts a
 JOIN identity.account_credentials ac USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
 JOIN identity.identifiers i USING(tenant_id,user_id)
 JOIN organization.memberships m USING(tenant_id,user_id)
 JOIN identity_mfa.factor_authorities f USING(tenant_id,user_id)
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.provider=$3 AND a.issuer=$4 AND a.subject=$5 AND a.linked AND a.version=1 AND a.social_link_version=1
 AND c.credential_id=$6 AND c.kind=3 AND c.owner='sso' AND c.version=1 AND c.enabled
 AND i.canonical_value=$7 AND i.verified AND i.normalization_profile='email-v1' AND i.normalization_version=1
 AND m.organization_id=$8 AND m.role='member' AND m.state='active' AND m.version=1 AND m.authorization_version=1
 AND f.version=1 AND f.active_factors=0 AND f.initialized_command_id=$9 AND f.initialized_purpose IS NULL
 AND f.sso_oidc_initialized_purpose IS NULL AND f.sso_oauth2_initialized_purpose IS NULL AND f.sso_saml_initialized_purpose='identity.sso.saml-acs')`,
		string(spec.TenantID), string(spec.UserID), provider, nativeSAMLCallbackIssuer, nativeSAMLCallbackSubject, spec.Authentication.CredentialID, nativeSAMLJITMailbox, string(profile.OrganizationID), x.callback.binary).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("SAML first login lacks exact account/member/factor provenance", err)
	}
	currentEffects := nativeSAMLCallbackSuccessCounts(t, x.callback)
	if currentEffects[0] != effects[0]+1 || currentEffects[1] != effects[1]+1 || currentEffects[2] != effects[2]+1 || currentEffects[3] != effects[3]+2 || currentEffects[4] != effects[4]+1 || currentEffects[5] != effects[5]+1 {
		t.Fatal("SAML replay/session/audit/outbox effects did not commit once", effects, currentEffects)
	}
	bearer, err := got.Issuance.Token.Reveal()
	if err != nil || bearer == "" {
		t.Fatal("committed SAML first login withheld its original bearer", err)
	}
	if csrf, err := got.CSRF.Reveal(); err != nil || csrf == "" || got.Issuance.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, got.CSRF, x.callback.csrf) != nil {
		t.Fatal("committed SAML first login lacks original session-bound CSRF", err)
	}
	assertNativeSAMLJITSessionUsable(t, x, got, bearer)
	repeated, _ := x.callback.completion.SigninCallback(f.ctx, x.callback.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, repeated)
	if nativeSAMLJITCounts(t, x) != after || nativeSAMLCallbackSuccessCounts(t, x.callback) != currentEffects {
		t.Fatal("original SAML retry repeated a durable JIT/session/replay effect")
	}
}

func assertNativeSAMLJITSessionUsable(t *testing.T, x nativeSAMLJITFixture, got ssopg.ProviderLoginCallbackResult, bearer string) {
	t.Helper()
	f := x.callback.start.start.enable.f
	spec, _ := got.Issuance.Session.Bindings()
	organizations, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: x.callback.start.start.config.GlobalAuthorityID, PolicyNamespace: "users", Audience: spec.Audience, AuthenticationMethod: "sso-saml", CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}
	reader, err := sessionpg.NewSelectedSessionServiceWithSSOSAML(f.pool, sessionpg.SelectedSessionServiceConfig{Repository: x.callback.start.start.config.Session,
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{x.callback.lookup}}}, sessionpg.SSOSAMLSessionAdmission{Profile: profile, Authority: organizations}, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(bearer)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := reader.Get(f.ctx, session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || !authenticated.Authenticated || authenticated.ValidateAt(time.Now().UTC()) != nil {
		t.Fatal("exact first-login bearer failed current native SAML/member authority", err)
	}
	actual, err := authenticated.Session.Bindings()
	if err != nil || actual.UserID != spec.UserID || actual.SessionID != spec.SessionID {
		t.Fatal("first-login bearer selected a different native session", err)
	}
}

func TestNativeSAMLJITCallbackDeniesUnselectedOrIneligibleFirstLogin(t *testing.T) {
	for _, mode := range []string{"unselected", "false", "absent", "string-verification", "wrong-domain", "mailbox-collision", "retired-subject", "capacity"} {
		t.Run(mode, func(t *testing.T) {
			x := newNativeSAMLJITFixture(t)
			f := x.callback.start.start.enable.f
			switch mode {
			case "unselected":
				x.callback.completion = x.unselected
				x.callback.request.SAMLResponse = nativeSAMLCallbackResponse // Original trusted-port linked-only profile.
			case "false":
				x.callback.request.SAMLResponse = x.response(t, nativeSAMLJITMailbox, "false")
			case "absent":
				x.callback.request.SAMLResponse = x.response(t, nativeSAMLJITMailbox, "")
			case "string-verification":
				x.callback.request.SAMLResponse = x.signed.signedResponse(t, `<a:Attribute Name="work_mail"><a:AttributeValue>`+nativeSAMLJITMailbox+`</a:AttributeValue></a:Attribute><a:Attribute Name="work_mail_verified"><a:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:string">true</a:AttributeValue></a:Attribute>`)
			case "wrong-domain":
				x.callback.request.SAMLResponse = x.response(t, "new-saml-member@other.example", "true")
			case "mailbox-collision":
				nativeCallbackJourneyExec(t, x.callback.start.start, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version,verified_at,normalization_profile,normalization_version)
VALUES($1,'owner','saml-existing-mailbox','email',$2::text,$2::text,true,false,1,2,1,clock_timestamp(),'email-v1',1)`, string(x.callback.start.start.config.TenantID), nativeSAMLJITMailbox)
			case "retired-subject":
				profile := x.callback.start.profiles[0]
				provider, err := ssopg.SSOSAMLAccountProviderNamespace(profile.OrganizationID, profile.ProviderID)
				if err != nil {
					t.Fatal(err)
				}
				nativeCallbackJourneyExec(t, x.callback.start.start, `WITH a AS (SELECT $2::text AS provider,$3::text AS issuer,$4::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT $1,'owner','saml-retired-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,false FROM a`, string(x.callback.start.start.config.TenantID), provider, nativeSAMLCallbackIssuer, nativeSAMLCallbackSubject)
			case "capacity":
				x.config.Profiles[0].MaximumMembers = 1
				var err error
				x.callback.completion, err = x.unselected.WithJIT(x.config)
				if err != nil {
					t.Fatal(err)
				}
			}
			before, effects := nativeSAMLJITCounts(t, x), nativeSAMLCallbackSuccessCounts(t, x.callback)
			got, err := x.callback.completion.SigninCallback(f.ctx, x.callback.request)
			assertNativeSAMLCallbackWithholdsIssuance(t, got)
			if got.Completion.Outcome == identity.CommitOutcomeCommitted || nativeSAMLJITCounts(t, x) != before || nativeSAMLCallbackSuccessCounts(t, x.callback) != effects {
				t.Fatal("ineligible SAML first login retained identity/member/factor/session/replay effects", got.Completion.Outcome)
			}
			if mode == "mailbox-collision" {
				if !errors.Is(err, sso.ErrConflict) || got.Completion.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("existing mailbox did not retain the Kernel's known collision refusal", got.Completion.Outcome, err)
				}
			} else if !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("ineligible SAML first login did not return stable public forbidden", got.Completion.Outcome, err)
			}
		})
	}
}

func TestNativeSAMLJITCallbackLateOutboxFailureRollsBackWholeGraph(t *testing.T) {
	x := newNativeSAMLJITFixture(t)
	f := x.callback.start.start.enable.f
	before, effects := nativeSAMLJITCounts(t, x), nativeSAMLCallbackSuccessCounts(t, x.callback)
	nativeCallbackJourneyExec(t, x.callback.start.start, `CREATE SEQUENCE sso_providers.saml_jit_late_attempts;
CREATE FUNCTION sso_providers.reject_saml_jit_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.topic='session.created.v1' THEN
  IF NOT EXISTS(SELECT 1 FROM identity.identifiers i JOIN identity.users u USING(tenant_id,user_id)
   JOIN organization.memberships m USING(tenant_id,user_id) JOIN identity_mfa.factor_authorities f USING(tenant_id,user_id)
   JOIN organization_sessions.sessions s USING(tenant_id,user_id)
   WHERE i.canonical_value='new-saml-member@example.com' AND i.verified AND u.status='active'
   AND m.role='member' AND m.state='active' AND f.version=1 AND f.active_factors=0 AND s.state='active') THEN
   RAISE EXCEPTION 'fixture did not reach actual provisional SAML JIT graph';
  END IF;
  PERFORM nextval('sso_providers.saml_jit_late_attempts');
  RAISE EXCEPTION 'controlled original SAML JIT outbox rollback';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reject_saml_jit_outbox BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_saml_jit_outbox()`)
	got, err := x.callback.completion.SigninCallback(f.ctx, x.callback.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, got)
	var reached bool
	if readErr := f.pool.Raw().QueryRow(f.ctx, `SELECT is_called FROM sso_providers.saml_jit_late_attempts`).Scan(&reached); readErr != nil || !reached {
		t.Fatal("callback failed before actual complete graph reached late outbox boundary", readErr)
	}
	if err == nil || got.Completion.Outcome != identity.CommitOutcomeNotCommitted || nativeSAMLJITCounts(t, x) != before || nativeSAMLCallbackSuccessCounts(t, x.callback) != effects {
		t.Fatal("late failure retained original SAML JIT/member/factor/authority/session/replay effects", got.Completion.Outcome, err)
	}
}

// A rejecting login hook sees one redacted SAML JIT proposal and refuses the
// first login through the Kernel terminal: the callback custody is erased,
// the command ends denied with one denial audit and released one-use state,
// and a retry returns the same forbidden outcome without a second hook call.
func TestNativeSAMLJITCallbackRejectingLoginHook(t *testing.T) {
	x := newNativeSAMLJITFixture(t)
	f := x.callback.start.start.enable.f
	recorder := &nativeJourneyLoginHook{reject: true}
	hooks, err := ssopg.NewLoginHooks([]identity.Hook{recorder}, ssopg.LoginHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	config := x.callback.completionConfig
	config.Hooks = hooks
	plain, err := ssopg.NewProviderSAMLLoginCompletionService(x.callback.start.start.service, config)
	if err != nil {
		t.Fatal(err)
	}
	if x.callback.completion, err = plain.WithJIT(x.config); err != nil {
		t.Fatal(err)
	}
	tenant, entered := x.callback.start.start.config.TenantID, identity.CommandID(x.callback.callback)
	// A not-committed receipt whose login custody is still pending, as after a
	// dependency failure or deadline, stays unavailable.
	if err := ssopg.StoredNotCommittedErrorForTest(f.ctx, x.callback.start.router, tenant, entered, false); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a pending login transaction's not-committed receipt was not unavailable", err)
	}
	before, effects := nativeSAMLJITCounts(t, x), nativeSAMLCallbackSuccessCounts(t, x.callback)
	got, err := x.callback.completion.SigninCallback(f.ctx, x.callback.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, got)
	if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("a rejecting login hook did not settle the SAML first login as a known refusal", got.Completion.Outcome, err)
	}
	if nativeSAMLJITCounts(t, x) != before || nativeSAMLCallbackSuccessCounts(t, x.callback) != effects {
		t.Fatal("a rejected SAML first login wrote identity, member, session, replay or success effects")
	}
	if len(recorder.before) != 1 || len(recorder.after) != 0 || recorder.field(t, "sso_login_kind") != "jit-create" ||
		recorder.field(t, "sso_login_protocol") != "saml" || recorder.field(t, "sso_login_user") != "" {
		t.Fatal("the rejecting hook did not see exactly one redacted SAML JIT proposal")
	}
	for _, field := range recorder.before[0].Fields {
		if strings.Contains(field.Value.String, "@") {
			t.Fatal("a login hook saw the asserted mailbox", field.Name)
		}
	}
	assertNativeSAMLCallbackRefusalSettled(t, x.callback)
	repeated, err := x.callback.completion.SigninCallback(f.ctx, x.callback.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, repeated)
	if !errors.Is(err, sso.ErrForbidden) || repeated.Completion != (identity.CommandResult{}) || len(recorder.before) != 1 {
		t.Fatal("a second ACS after the refusal reached the Kernel, Generate or the hook", repeated.Completion.Outcome, err)
	}
	assertNativeSAMLCallbackRefusalSettled(t, x.callback)
	// A racing ACS that passed lookup before the refusal replays the stored
	// not-committed receipt; the erased custody marks it as the denial.
	if err := ssopg.StoredNotCommittedErrorForTest(f.ctx, x.callback.start.router, tenant, entered, false); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("the refused callback's replayed receipt was not forbidden", err)
	}
}

func assertNativeSAMLCallbackRefusalSettled(t *testing.T, x *nativeSAMLCallbackFixture) {
	t.Helper()
	f := x.start.start.enable.f
	var completed, erased, terminal bool
	var denials, released int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
l.completed_at IS NOT NULL,l.verifier_envelope IS NULL,
j.state='aborted' AND j.result IS NOT NULL AND j.command_plan IS NULL AND j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL,
(SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.login' AND correlation_id=$2 AND outcome<>$4),
(SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND command_id=$2 AND state='released' AND uses=0)
FROM sso_providers.login_transactions l
JOIN identity.commands j ON j.tenant_id=l.tenant_id AND j.command_id=$3 AND j.purpose='identity.sso.saml-acs'
WHERE l.tenant_id=$1 AND l.callback_command_id=$2`, string(x.start.start.config.TenantID), x.callback, x.binary, int16(audit.OutcomeSucceeded)).
		Scan(&completed, &erased, &terminal, &denials, &released)
	if err != nil || !completed || !erased || !terminal || denials != 1 || released != 1 {
		t.Fatal("SAML refusal did not erase custody, release one-use state and commit one denial terminal", err, completed, erased, terminal, denials, released)
	}
}
