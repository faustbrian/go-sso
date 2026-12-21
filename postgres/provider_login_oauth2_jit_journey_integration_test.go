//go:build integration

package postgres_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeOAuth2JITCreatesOrdinaryMemberAndUsableSession(t *testing.T) {
	for _, adapter := range []bool{false, true} {
		name := "native"
		var factory ssopg.OAuth2ProtocolAdapterFactory
		if adapter {
			name = "standalone-adapter"
			factory = nativeOAuth2JITAdapter
		}
		t.Run(name, func(t *testing.T) {
			x := newNativeOAuth2JourneyFixtureWithAdapter(t, "jit-new", factory)
			before := nativeOAuth2JITCounts(t, x)
			got, err := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
			if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed || x.posts.Load() != 1 || x.identities.Load() != 1 {
				logNativeOAuth2JITFailure(t, x)
				t.Fatal("selected first OAuth2 login did not commit once", got.Completion.Outcome, err)
			}
			spec, err := got.Issuance.Session.Bindings()
			if err != nil || spec.UserID == "" || spec.UserID == "owner" || spec.Authentication.Proof.Method != "sso-oauth2" || spec.Authentication.CredentialID == "" || spec.Remember != x.start.originalFlow.Intent.Remember {
				t.Fatal("first OAuth2 login lost prospective identity/protocol/remember", err)
			}
			after := nativeOAuth2JITCounts(t, x)
			assertOAuth2JITGraphDelta(t, before, after)
			assertOAuth2JITInitialGraph(t, x, got)
			replayed, _ := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
			assertNativeOAuth2JourneyNoDisclosure(t, replayed)
			if x.posts.Load() != 1 || x.identities.Load() != 1 || nativeOAuth2JITCounts(t, x) != after {
				t.Fatal("original OAuth2 replay exchanged or created the graph again")
			}
			bearer, err := got.Issuance.Token.Reveal()
			if err != nil || bearer == "" {
				t.Fatal("acknowledged OAuth2 JIT session withheld bearer", err)
			}
			csrf, err := got.CSRF.Reveal()
			if err != nil || csrf == "" {
				t.Fatal("acknowledged OAuth2 JIT session withheld CSRF", err)
			}
			assertNativeOAuth2JourneyCookieAndLogout(t, x, got, bearer, csrf)
		})
	}
}

func logNativeOAuth2JITFailure(t *testing.T, x nativeOAuth2JourneyFixture) {
	t.Helper()
	f := x.start.enable.f
	var callback, browser string
	var completed, verifier bool
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT l.callback_command_id,l.completed_at IS NOT NULL,l.verifier_envelope IS NOT NULL,p.state
FROM sso_providers.login_transactions l JOIN organization_sessions.preauth_transactions p ON p.tenant_id=l.tenant_id AND p.flow_id=$2
WHERE l.start_command_id=$1`, x.startedID, string(x.start.browser.FlowID)).Scan(&callback, &completed, &verifier, &browser)
	if err != nil {
		t.Logf("OAuth2 JIT failure: posts=%d identities=%d; custody observation unavailable", x.posts.Load(), x.identities.Load())
		return
	}
	command, err := base64.RawURLEncoding.DecodeString(callback)
	if err != nil {
		t.Log("OAuth2 JIT failure: malformed stored command identifier")
		return
	}
	var state, terminal string
	var profile int
	var output, plan, result bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(state,'foundation'),COALESCE(preparation_profile::integer,0),
preparation_ciphertext IS NOT NULL,command_plan IS NOT NULL,result IS NOT NULL,COALESCE(terminal_class,'none')
FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.oauth-callback' AND command_id=$2`, string(x.start.config.TenantID), command).
		Scan(&state, &profile, &output, &plan, &result, &terminal)
	if err != nil {
		t.Logf("OAuth2 JIT failure: posts=%d identities=%d completed=%t verifier=%t browser=%s; journal observation unavailable", x.posts.Load(), x.identities.Load(), completed, verifier, browser)
		return
	}
	t.Logf("OAuth2 JIT failure: posts=%d identities=%d completed=%t verifier=%t browser=%s journal=%s profile=%d output=%t plan=%t result=%t terminal=%s",
		x.posts.Load(), x.identities.Load(), completed, verifier, browser, state, profile, output, plan, result, terminal)
}

func TestNativeOAuth2JITDeniesUnselectedOrIneligibleFirstLogin(t *testing.T) {
	for _, mode := range []string{"jit-disabled", "jit-unverified", "jit-wrong-domain", "jit-mailbox-conflict", "jit-retired-subject", "jit-occupied-subject", "jit-at-capacity"} {
		t.Run(mode, func(t *testing.T) {
			x := newNativeOAuth2JourneyFixture(t, mode)
			if mode == "jit-disabled" {
				selected, err := x.completion.WithJIT(nativeOAuth2JITConfig(t, x.start))
				if err != nil || selected == x.completion {
					t.Fatal("JIT selection did not return an independent service", err)
				}
				// Use the original service: selecting a copy cannot enable it.
			}
			if mode == "jit-mailbox-conflict" {
				nativeCallbackJourneyExec(t, x.start.providerLoginStartFixture, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version,verified_at,normalization_profile,normalization_version)
VALUES($1,'owner','occupied-oauth2-mail','email',$2::text,$2::text,true,false,1,2,1,clock_timestamp(),'email-v1',1)`, string(x.start.config.TenantID), nativeOAuth2JITMailbox)
			}
			if mode == "jit-retired-subject" || mode == "jit-occupied-subject" {
				provider, err := ssopg.SSOOAuth2AccountProviderNamespace(x.start.profile.OrganizationID, x.start.profile.ProviderID)
				if err != nil {
					t.Fatal(err)
				}
				nativeCallbackJourneyExec(t, x.start.providerLoginStartFixture, `WITH a AS (SELECT $2::text AS provider,$3::text AS issuer,$4::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT $1,'owner','occupied-oauth2-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,$5 FROM a`, string(x.start.config.TenantID), provider, nativeOAuth2JourneyIssuer, nativeOAuth2JourneySubject, mode == "jit-occupied-subject")
			}
			before := nativeOAuth2JITCounts(t, x)
			got, err := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
			if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome == identity.CommitOutcomeCommitted || x.posts.Load() != 1 || x.identities.Load() != 1 {
				t.Fatal("ineligible OAuth2 first login did not deny uniformly", got.Completion.Outcome, err)
			}
			assertNativeOAuth2JourneyNoDisclosure(t, got)
			if nativeOAuth2JITCounts(t, x) != before {
				t.Fatal("denied first login retained a partial identity/member/factor/session/token graph")
			}
			completion := x.completion
			if mode == "jit-mailbox-conflict" {
				start, err := ssopg.NewProviderLoginServiceWithOAuth2(x.start.router, x.start.config, []ssopg.StaticOAuth2LoginProfile{x.start.profile})
				if err != nil {
					t.Fatal("reconstruct original callback owner after terminal mailbox denial", err)
				}
				completion, err = ssopg.NewProviderOAuth2LoginCompletionService(start, x.completionConfig, []ssopg.StaticOAuth2CompletionProfile{x.transport})
				if err != nil {
					t.Fatal(err)
				}
				completion, err = completion.WithJIT(nativeOAuth2JITConfig(t, x.start))
				if err != nil {
					t.Fatal(err)
				}
			}
			replayed, replayErr := completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
			if mode == "jit-mailbox-conflict" && (!errors.Is(replayErr, sso.ErrForbidden) || !reflect.DeepEqual(replayed.Completion, got.Completion)) {
				t.Fatal("reconstructed owner lost the original typed mailbox denial or exact terminal receipt", replayErr)
			}
			assertNativeOAuth2JourneyNoDisclosure(t, replayed)
			if x.posts.Load() != 1 || x.identities.Load() != 1 || nativeOAuth2JITCounts(t, x) != before {
				t.Fatal("denied original replay repeated exchange or durable work")
			}
		})
	}
}

func TestNativeOAuth2JITPreservesExistingLinkedMember(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "jit-linked")
	before := nativeOAuth2JITCounts(t, x)
	got, err := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("JIT selection changed an existing linked login", err)
	}
	spec, err := got.Issuance.Session.Bindings()
	if err != nil || spec.UserID != "owner" {
		t.Fatal("JIT replaced an existing linked identity", err)
	}
	after := nativeOAuth2JITCounts(t, x)
	before.sessions++
	before.families++
	before.issuances++
	before.tokens++
	if after != before {
		t.Fatal("selected JIT changed linked identity/membership/authority")
	}
}

func TestNativeOAuth2JITLateOutboxFailureRollsBackWholeGraph(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "jit-outbox")
	before := nativeOAuth2JITCounts(t, x)
	nativeCallbackJourneyExec(t, x.start.providerLoginStartFixture, `CREATE SEQUENCE sso_providers.oauth2_jit_outbox_attempts;
CREATE FUNCTION sso_providers.reject_oauth2_jit_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.topic='session.created.v1' THEN
  IF NOT EXISTS(SELECT 1 FROM identity.identifiers i JOIN identity.users u USING(tenant_id,user_id)
   JOIN organization.memberships m USING(tenant_id,user_id) JOIN identity_mfa.factor_authorities f USING(tenant_id,user_id)
   JOIN organization_sessions.sessions s USING(tenant_id,user_id)
   WHERE i.canonical_value='new-oauth2-member@example.com' AND i.verified AND u.status='active'
    AND m.role='member' AND m.state='active' AND f.version=1 AND f.active_factors=0
    AND f.sso_oauth2_initialized_purpose='identity.sso.oauth-callback' AND s.state='active') THEN
   RAISE EXCEPTION 'fixture did not reach complete provisional OAuth2 JIT graph';
  END IF;
  PERFORM nextval('sso_providers.oauth2_jit_outbox_attempts');
  RAISE EXCEPTION 'controlled native OAuth2 JIT outbox rollback';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reject_oauth2_jit_outbox BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_oauth2_jit_outbox()`)
	got, err := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
	if err == nil || got.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("late OAuth2 JIT outbox failure committed", err)
	}
	assertNativeOAuth2JourneyNoDisclosure(t, got)
	var reached bool
	if err := x.start.enable.f.pool.Raw().QueryRow(x.start.enable.f.ctx, `SELECT is_called FROM sso_providers.oauth2_jit_outbox_attempts`).Scan(&reached); err != nil || !reached {
		t.Fatal("failure occurred before complete provisional JIT graph", err)
	}
	if nativeOAuth2JITCounts(t, x) != before {
		t.Fatal("late rollback retained partial OAuth2 JIT graph")
	}
	replayed, _ := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
	assertNativeOAuth2JourneyNoDisclosure(t, replayed)
	if x.posts.Load() != 1 || x.identities.Load() != 1 || nativeOAuth2JITCounts(t, x) != before {
		t.Fatal("late failed replay repeated exchange or graph")
	}
}

func TestNativeOAuth2JITLostCommitAcknowledgementDoesNotDiscloseOrRepeat(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "jit-new")
	ctx := x.start.enable.f.ctx
	before := nativeOAuth2JITCounts(t, x)
	pool, fault := providerLossPool(t, x.start.enable.f, "INSERT INTO sso_providers.provider_login_token_sets")
	copyFixture := *x.start.enable.f
	copyFixture.pool = pool
	enabled := x.start.enable
	enabled.f = &copyFixture
	router, err := newProviderRouter(t, enabled, 4).WithProtocolRegistry()
	if err != nil {
		t.Fatal(err)
	}
	start, err := ssopg.NewProviderLoginServiceWithOAuth2(router, x.start.config, []ssopg.StaticOAuth2LoginProfile{x.start.profile})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := ssopg.NewProviderOAuth2LoginCompletionService(start, x.completionConfig, []ssopg.StaticOAuth2CompletionProfile{x.transport})
	if err != nil {
		t.Fatal(err)
	}
	completion, err = completion.WithJIT(nativeOAuth2JITConfig(t, x.start))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := completion.SigninCallbackOAuth2(ctx, x.request)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || lost.Completion.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("actual lost COMMIT acknowledgement did not preserve unknown result", lost.Completion.Outcome, err)
	}
	assertNativeOAuth2JourneyNoDisclosure(t, lost)
	committed := nativeOAuth2JITCounts(t, x)
	assertOAuth2JITGraphDelta(t, before, committed)
	repeated, _ := x.completion.SigninCallbackOAuth2(ctx, x.request)
	assertNativeOAuth2JourneyNoDisclosure(t, repeated)
	if x.posts.Load() != 1 || x.identities.Load() != 1 || nativeOAuth2JITCounts(t, x) != committed {
		t.Fatal("lost-ack recovery repeated provider or creation")
	}
}

func assertOAuth2JITGraphDelta(t *testing.T, before, after nativeJITCounts) {
	t.Helper()
	before.users++
	before.identifiers++
	before.accounts++
	before.credentials++
	before.associations++
	before.members++
	before.factors++
	before.policies += 2
	before.sessions++
	before.families++
	before.issuances++
	before.tokens++
	before.organizationVersion++
	before.memberCount++
	if after != before {
		t.Fatalf("first OAuth2 login did not create exactly one ordinary graph without owner/credential epoch change: want=%+v got=%+v", before, after)
	}
}

func assertOAuth2JITInitialGraph(t *testing.T, x nativeOAuth2JourneyFixture, got ssopg.ProviderLoginCallbackResult) {
	t.Helper()
	spec, err := got.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	command, err := base64.RawURLEncoding.DecodeString(string(got.Completion.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := ssopg.SSOOAuth2AccountProviderNamespace(x.start.profile.OrganizationID, x.start.profile.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	var user, email, account, member, factor, token, terminal, effects bool
	err = x.start.enable.f.pool.Raw().QueryRow(x.start.enable.f.ctx, `SELECT
EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND version=1 AND authority_version=1 AND identifier_version=1 AND credential_version=1),
EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email' AND canonical_value=$3 AND display_value=$3 AND verified AND NOT is_primary AND version=1 AND verification_state=2 AND verification_version=1 AND verified_at IS NOT NULL AND normalization_profile='email-v1' AND normalization_version=1),
EXISTS(SELECT 1 FROM identity.accounts a JOIN identity.account_credentials c USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references r USING(tenant_id,user_id,credential_id) WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.provider=$4 AND a.issuer=$5 AND a.subject=$6 AND a.version=1 AND a.social_link_version=1 AND a.linked AND c.credential_id=$7 AND r.kind=3 AND r.owner='sso' AND r.version=1 AND r.enabled AND r.expires_at IS NULL),
EXISTS(SELECT 1 FROM organization.memberships WHERE tenant_id=$1 AND user_id=$2 AND organization_id=$8 AND role='member' AND state='active' AND version=1 AND authorization_version=1),
EXISTS(SELECT 1 FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2 AND version=1 AND active_factors=0 AND initialized_command_id=$9 AND initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NULL AND sso_oauth2_initialized_purpose='identity.sso.oauth-callback'),
EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND user_id=$2 AND callback_command_id=$10 AND account_provider=$4 AND octet_length(token_ciphertext)>0),
EXISTS(SELECT 1 FROM sso_providers.login_transactions l
 JOIN identity.commands j ON j.tenant_id=l.tenant_id AND j.command_id=$9 AND j.purpose='identity.sso.oauth-callback'
 JOIN public.capability_identity_one_use c ON c.tenant_id=l.tenant_id AND c.command_id=l.callback_command_id AND c.purpose=j.purpose
 JOIN organization_sessions.preauth_transactions p ON p.tenant_id=l.tenant_id AND p.flow_id=$11
 WHERE l.tenant_id=$1 AND l.callback_command_id=$10 AND l.protocol='oauth2' AND l.completed_at IS NOT NULL AND l.verifier_envelope IS NULL
 AND j.state='committed' AND j.result IS NOT NULL AND j.terminal_class='committed' AND j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND c.state='finalized' AND c.uses=1 AND p.state='consumed'),
(SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.login' AND correlation_id=$10 AND outcome=$12)=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$9 AND m.topic='session.created.v1')=1`, string(spec.TenantID), string(spec.UserID), nativeOAuth2JITMailbox, provider, nativeOAuth2JourneyIssuer, nativeOAuth2JourneySubject, string(spec.Authentication.CredentialID), string(x.start.profile.OrganizationID), command, string(got.Completion.Binding.CommandID), string(x.start.browser.FlowID), int16(audit.OutcomeSucceeded)).Scan(&user, &email, &account, &member, &factor, &token, &terminal, &effects)
	if err != nil || !user || !email || !account || !member || !factor || !token || !terminal || !effects {
		t.Fatal("native OAuth2 JIT graph lacks exact identity/provenance/member/token/terminal/effect state", user, email, account, member, factor, token, terminal, effects, err)
	}
	if got.Issuance.Token == (session.Token{}) {
		t.Fatal("acknowledged native JIT graph withheld session custody")
	}
}
