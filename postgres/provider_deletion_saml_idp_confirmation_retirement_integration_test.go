//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type unstartedSAMLIDPConfirmationRetirer interface {
	RetireUnstartedSAMLIDPConfirmation(context.Context, *ssopg.ProviderSAMLIDPArrivalService, sso.ProviderID, organization.CascadeID, identity.CommandID) error
}

type providerDeletionSessionNonIssuanceIdPObserver interface {
	ObserveProviderDeletionSessionNonIssuance(context.Context, sso.ProviderID, organization.CascadeID, uint64, ssopg.ProviderDeletionSessionNonIssuanceQuery) (bool, error)
}

func TestNativeProviderDeletionRetiresOnlyUnstartedSAMLIDPConfirmation(t *testing.T) {
	for _, state := range []string{"unstarted", "legal-hold", "retired-completion-claim"} {
		t.Run(state, func(t *testing.T) { assertNativeSAMLIDPConfirmationRetirement(t, state) })
	}
}

func assertNativeSAMLIDPConfirmationRetirement(t *testing.T, state string) {
	t.Helper()
	x := newNativeSAMLIDPAdmissionFixture(t)
	seedSAMLIDPLinkedRecipient(t, x)
	f, tenant := x.enable.f, x.enable.proof.TenantID
	installNativeSAMLIDPConfirmationStorage(t, x, false)
	// SAML activation already installed the protocol registry. Do not replay it.
	installNativeProviderDeletionHistory(t, f, false)
	idp := prepareNativeSAMLIDPConfirmation(t, x)
	arrival, confirmation, pending, request := idp.arrival, idp.confirmation, idp.pending, idp.request
	existingSessions := idp.existingSessions
	verifications := func() int { return *idp.verifications }
	var original []byte
	var unstarted bool
	var linkedUser identity.UserID
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(p),
 p.completed_at IS NULL AND p.completion_command_id IS NULL AND p.binding_envelope IS NOT NULL
 AND p.confirmation_key_version IS NOT NULL AND octet_length(p.browser_digest)=32 AND octet_length(p.form_digest)=32
 AND p.browser_digest<>p.form_digest AND p.expires_at>statement_timestamp()
 AND NOT EXISTS (SELECT 1 FROM identity.identity_command_id_claims WHERE tenant_id=p.tenant_id AND purpose=p.completion_purpose)
 AND NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=p.tenant_id AND purpose=p.completion_purpose),
 p.user_id
 FROM sso_providers.saml_idp_confirmations p
 WHERE p.tenant_id=$1 AND p.confirmation_id=decode(translate($2,'-_','+/')||'==','base64')`, tenant, string(pending.CommandID)).
		Scan(&original, &unstarted, &linkedUser); err != nil || !unstarted || verifications() != 1 || linkedUser == "" {
		t.Fatal("establish pending custody and absence of every confirmation claim, including the original future command", err)
	}
	defer clear(original)
	switch state {
	case "legal-hold":
		tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=true,deletion_legal_hold_version=2 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
			string(tenant), string(x.profile.OrganizationID), string(x.profile.ProviderID))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("establish the provider's original hold before deletion", err)
		}
	case "retired-completion-claim":
		completion, err := ssopg.SAMLIDPCompletionIDForTest(f.ctx, arrival, request)
		if err != nil {
			t.Fatal("resolve the original private completion identity", err)
		}
		command, err := base64.RawURLEncoding.Strict().DecodeString(string(completion))
		if err != nil || len(command) != 16 {
			t.Fatal("decode original completion identity", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, command); err != nil {
			t.Fatal("retain the original global completion identity without a scoped journal row", err)
		}
	}
	admin := nativeProviderDeletionService(t, x.enable.base, false)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(x.profile.ProviderID), ExpectedVersion: x.profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit the exact pending provider deletion", err)
	}
	var fenced, intact bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT NOT p.enabled AND p.deletion_cascade_id=c.cascade_id
 AND c.aggregate_version=p.metadata_version AND c.generation=1 AND c.state='pending',to_jsonb(a)=$5::jsonb
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c
 ON c.cascade_id=p.deletion_cascade_id
 JOIN sso_providers.saml_idp_confirmations a ON a.tenant_id=p.tenant_id AND a.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.provider_id=$2 AND c.cascade_id=decode(translate($3,'-_','+/')||'==','base64')
 AND a.confirmation_id=decode(translate($4,'-_','+/')||'==','base64')`, tenant, string(x.profile.ProviderID), string(deleted.Cascade.CascadeID), string(pending.CommandID), original).
		Scan(&fenced, &intact); err != nil || !fenced || !intact {
		t.Fatal("prove the committed deletion fence retained the exact unstarted arrival", err)
	}
	assertUnresolvedSessionCandidate := func() {
		t.Helper()
		page, err := admin.ListProviderDeletionSessionCandidates(f.ctx, x.profile.ProviderID, deleted.Cascade.CascadeID,
			deleted.Cascade.Generation, ssopg.ProviderDeletionSessionCandidateQuery{Source: ssopg.ProviderDeletionSessionIDP, Limit: 1})
		if err != nil || len(page.Candidates) != 1 || page.NextAfter != "" {
			t.Fatal("discover exactly the retained original IdP arrival without a continuation", err)
		}
		candidate := page.Candidates[0]
		if candidate.SourceCommandID != pending.CommandID || candidate.IssuanceCommandID != "" || candidate.State != ssopg.ProviderDeletionSessionUnresolved {
			t.Fatal("pending or retired confirmation custody must not establish session issuance")
		}
	}
	if state == "unstarted" {
		installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SAMLIDPVersion: 861})
		assertUnresolvedSessionCandidate()
	}
	retirer, ok := any(admin).(unstartedSAMLIDPConfirmationRetirer)
	if !ok {
		t.Fatal("native deletion cannot retire genuine unstarted IdP confirmation custody")
	}
	nonIssuance, ok := any(admin).(providerDeletionSessionNonIssuanceIdPObserver)
	if !ok {
		t.Fatal("native deletion cannot observe exact IdP session non-issuance")
	}
	nonIssuanceQuery := ssopg.ProviderDeletionSessionNonIssuanceQuery{
		Source: ssopg.ProviderDeletionSessionIDP, SourceCommandID: pending.CommandID, Login: nil,
	}
	assertExactSessionNonIssuance := func(want bool) {
		t.Helper()
		observed, err := nonIssuance.ObserveProviderDeletionSessionNonIssuance(f.ctx, x.profile.ProviderID,
			deleted.Cascade.CascadeID, deleted.Cascade.Generation, nonIssuanceQuery)
		if err != nil || observed != want {
			t.Fatal("exact IdP session non-issuance must require genuine terminal retirement", state, observed, want, err)
		}
	}

	// Apply the forward history to populated legacy pending custody.
	installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationRetirementMigrationSource{Version: 826, ValidationVersion: 827})
	assertExactSessionNonIssuance(false)
	if err := retirer.RetireUnstartedSAMLIDPConfirmation(f.ctx, arrival, x.profile.ProviderID, deleted.Cascade.CascadeID, pending.CommandID); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured arrival could inspect confirmation admission", err)
	}
	retirementArrival, err := arrival.WithConfirmationRetirement(kernel.CommandQueryPolicy{
		Clock: clock.System{}, PolicyVersion: 1, Authorization: idpFixtureQueryPolicy{},
	})
	if err != nil {
		t.Fatal("select native confirmation retirement observer", err)
	}
	if err := retirer.RetireUnstartedSAMLIDPConfirmation(f.ctx, retirementArrival, "other-provider", deleted.Cascade.CascadeID, pending.CommandID); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("unrelated provider selected the pending confirmation", err)
	}
	denied := nativeProviderDeletionService(t, x.enable.base, true)
	if err := denied.RetireUnstartedSAMLIDPConfirmation(f.ctx, retirementArrival, x.profile.ProviderID, deleted.Cascade.CascadeID, pending.CommandID); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("unauthorized deletion owner retired the pending confirmation", err)
	}
	deniedNonIssuance, ok := any(denied).(providerDeletionSessionNonIssuanceIdPObserver)
	if !ok {
		t.Fatal("native deletion owner has no exact IdP session non-issuance observer")
	}
	if observed, err := deniedNonIssuance.ObserveProviderDeletionSessionNonIssuance(f.ctx, x.profile.ProviderID,
		deleted.Cascade.CascadeID, deleted.Cascade.Generation, nonIssuanceQuery); !errors.Is(err, sso.ErrForbidden) || observed {
		t.Fatal("unauthorized deletion owner observed exact IdP session non-issuance", err)
	}
	if state != "unstarted" {
		err := retirer.RetireUnstartedSAMLIDPConfirmation(f.ctx, retirementArrival, x.profile.ProviderID, deleted.Cascade.CascadeID, pending.CommandID)
		if !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("retired an ineligible confirmation", state, err)
		}
		assertExactSessionNonIssuance(false)
		var unchanged bool
		err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (to_jsonb(p)-ARRAY['retired_at','retirement_command_id'])=$3::jsonb
 AND p.retired_at IS NULL AND p.retirement_command_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM audit.records WHERE action='identity.sso.saml-idp-confirmation.retire-unstarted')
 AND NOT EXISTS (SELECT 1 FROM outbox_messages WHERE topic='sso.provider_login.retired.v1')
 FROM sso_providers.saml_idp_confirmations p
 WHERE p.tenant_id=$1 AND p.confirmation_id=decode(translate($2,'-_','+/')||'==','base64')`,
			string(tenant), string(pending.CommandID), original).Scan(&unchanged)
		if err != nil || !unchanged {
			t.Fatal("denial changed the original confirmation custody", state, err)
		}
		return
	}

	var firstTerminal []byte
	defer func() { clear(firstTerminal) }()
	assertSSODrain(t, f.pool, string(tenant), string(x.profile.OrganizationID), string(x.profile.ProviderID), string(deleted.Cascade.CascadeID), "saml-idp-confirmation", true)
	for attempt := range 2 {
		if err := retirer.RetireUnstartedSAMLIDPConfirmation(f.ctx, retirementArrival, x.profile.ProviderID, deleted.Cascade.CascadeID, pending.CommandID); err != nil {
			t.Fatal("retire and repeat the original unstarted IdP confirmation", err)
		}
		assertExactSessionNonIssuance(true)
		var retired, conserved bool
		var terminal []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.retired_at IS NOT NULL AND p.retirement_command_id IS NOT NULL
 AND p.completed_at IS NULL AND p.completion_command_id IS NULL
 AND p.binding_envelope IS NULL AND p.confirmation_key_version IS NULL AND p.browser_digest IS NULL AND p.form_digest IS NULL,
 (to_jsonb(p)-ARRAY['retired_at','retirement_command_id','binding_envelope','confirmation_key_version','browser_digest','form_digest'])=
 ($3::jsonb-ARRAY['retired_at','retirement_command_id','binding_envelope','confirmation_key_version','browser_digest','form_digest']),to_jsonb(p)
 FROM sso_providers.saml_idp_confirmations p
 WHERE p.tenant_id=$1 AND p.confirmation_id=decode(translate($2,'-_','+/')||'==','base64')`, tenant, string(pending.CommandID), original).
			Scan(&retired, &conserved, &terminal); err != nil || !retired || !conserved {
			t.Fatal("retirement did not erase sensitive custody while conserving original identity, times and non-completion", err)
		}
		if attempt == 0 {
			firstTerminal = terminal
		} else {
			unchanged := bytes.Equal(firstTerminal, terminal)
			clear(terminal)
			if !unchanged {
				t.Fatal("retirement repeat replaced the original terminal correlation")
			}
		}
		assertUnresolvedSessionCandidate()
		assertSSODrain(t, f.pool, string(tenant), string(x.profile.OrganizationID), string(x.profile.ProviderID), string(deleted.Cascade.CascadeID), "saml-idp-confirmation", false)
		got, err := confirmation.Confirm(f.ctx, request)
		assertNativeSAMLCallbackWithholdsIssuance(t, got)
		if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome == identity.CommitOutcomeCommitted || verifications() != 1 {
			t.Fatal("retired confirmation accepted the original browser pair or repeated SAML verification", err)
		}
	}
	query := identity.RecoveryQuery{CommandID: pending.CommandID, TenantID: tenant, UserID: linkedUser,
		ActorID: "native-saml-arrival", ActorKind: authorization.SubjectServiceAccount,
		OperationID: kernel.SSOSAMLIDPArrivalOperation().OperationID, RecordID: string(pending.CommandID)}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Tenant:   authorization.TenantID(tenant),
		Subject:  authorization.Subject{Kind: query.ActorKind, ID: authorization.SubjectID(query.ActorID)},
		Action:   authorization.Action(query.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(linkedUser)},
	}}
	recovered, err := arrival.RecoverArrival(f.ctx, query, caller)
	if _, _, _, disclosed := recovered.TakeConfirmation(); err != nil || disclosed ||
		recovered.Outcome != identity.CommitOutcomeCommitted || recovered.CommandID != pending.CommandID {
		t.Fatal("recover the original committed arrival without browser secrets", err)
	}
	assertNativeIDPArrivalCounts(t, f, 1, existingSessions)
	var clean, pendingCascade bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 NOT EXISTS (SELECT 1 FROM identity.identity_command_id_claims WHERE tenant_id=$1 AND purpose='identity.sso.saml-idp-init')
 AND NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.saml-idp-init')
 AND NOT EXISTS (SELECT 1 FROM organization_sessions.session_issuances WHERE tenant_id=$1 AND purpose='identity.sso.saml-idp-init')
 AND NOT EXISTS (SELECT 1 FROM sso_providers.saml_replay_members WHERE tenant_id=$1)
 AND NOT EXISTS (SELECT 1 FROM sso_providers.login_transactions WHERE tenant_id=$1)
 AND NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.saml-start')
 AND (SELECT count(*)=1 AND bool_and(uses=0) FROM public.capability_identity_one_use
  WHERE tenant_id=$1 AND purpose='identity.sso.saml-idp-init' AND origin_command_id=$3)
 AND (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.saml-idp-confirmation.retire-unstarted' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_login.retired.v1'),
 c.state='pending' AND (SELECT count(*)=9 AND bool_and(u.state='pending')
  FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND NOT EXISTS (SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.provider_deletion_cascades c
 WHERE c.cascade_id=decode(translate($2,'-_','+/')||'==','base64') AND c.generation=1`, tenant, string(deleted.Cascade.CascadeID), string(pending.CommandID)).
		Scan(&clean, &pendingCascade); err != nil || !clean || !pendingCascade {
		t.Fatal("local retirement fabricated confirmation success, consumed the original grant or acknowledged provider deletion", err)
	}
}

// assertSSODrain checks whether code keeps the sso deletion consumer pending.
func assertSSODrain(t *testing.T, pool *database.Pool, tenant, organization, provider, cascade, code string, want bool) {
	t.Helper()
	remaining, err := ssopg.SSODrainLimitationsForTest(context.Background(), pool, tenant, organization, provider, cascade)
	if err != nil || slices.Contains(remaining, code) != want {
		t.Fatal("sso deletion drain disagrees on", code, want, remaining, err)
	}
}

// installNativeSAMLIDPConfirmationStorage installs the IdP confirmation
// storage. With callbackHistory, the SP callback history already installed
// the shared session, CSRF, capability, sign-in and replay steps.
func installNativeSAMLIDPConfirmationStorage(t *testing.T, x *nativeSAMLIDPAdmissionFixture, callbackHistory bool) {
	t.Helper()
	f := x.enable.f
	if callbackHistory {
		installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationMigrationSource{Version: 438})
		installSAMLIDPStorage(t, f, sessionpg.SSOSAMLIDPSigninMigrationSource{Schema: "organization_sessions", Version: 440, ValidationVersion: 441})
		installSAMLIDPStorage(t, f, ssopg.SAMLIDPReplayMigrationSource{Version: 442, ValidationVersion: 443})
		return
	}
	installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationMigrationSource{Version: 392})
	capabilityBundle, concurrent := capabilityMigrations(t, 393, "native_saml_idp_capability")
	installSAMLIDPStorage(t, f, append(migrationList{capabilityBundle}, concurrent...))
	issuance, err := (sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{
		Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 394,
	}, Version: 395}).Load(f.ctx)
	if err != nil || len(issuance) != 3 || issuance[0].Version() != 20 {
		t.Fatal("load issuance after the fixture's installed session base", err)
	}
	installSAMLIDPStorage(t, f, migrationList(issuance[1:]))
	for _, source := range []migrations.Source{
		sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 396},
		sessionpg.SSOOIDCSigninMigrationSource{Schema: "organization_sessions", Version: 397, ValidationVersion: 398, PreviousConstraint: "session_issuances_purpose_check"},
		sessionpg.SSOOAuth2SigninMigrationSource{Schema: "organization_sessions", Version: 399, ValidationVersion: 400},
		sessionpg.SSOSAMLSigninMigrationSource{Schema: "organization_sessions", Version: 401, ValidationVersion: 402},
		sessionpg.SSOSAMLIDPSigninMigrationSource{Schema: "organization_sessions", Version: 403, ValidationVersion: 404},
		ssopg.SAMLReplayMigrationSource{Version: 405},
		ssopg.SAMLIDPReplayMigrationSource{Version: 406, ValidationVersion: 407},
	} {
		installSAMLIDPStorage(t, f, source)
	}
}

type nativeSAMLIDPConfirmationFixture struct {
	arrival          *ssopg.ProviderSAMLIDPArrivalService
	confirmation     *ssopg.ProviderSAMLIDPConfirmationService
	pending          ssopg.SAMLIDPArrivalResult
	request          ssopg.SAMLIDPConfirmationRequest
	existingSessions int
	verifications    *int
}

// prepareNativeSAMLIDPConfirmation commits one genuine unstarted IdP
// confirmation for the fixture's linked owner.
func prepareNativeSAMLIDPConfirmation(t *testing.T, x *nativeSAMLIDPAdmissionFixture) nativeSAMLIDPConfirmationFixture {
	t.Helper()
	f, tenant := x.enable.f, x.enable.proof.TenantID
	verifications := 0
	admission, err := ssopg.NewProviderSAMLIDPAdmissionService(x.router, ssopg.ProviderSAMLIDPAdmissionConfig{
		TenantID: tenant, Profiles: []ssopg.StaticSAMLIDPAdmissionProfile{{Provider: x.profile, MaximumAge: time.Minute}},
		Verify: func(ctx context.Context, input ssopg.SAMLIDPResponseVerificationInput) (ssopg.SAMLVerifiedResponse, error) {
			verifications++
			x.assertVerifierInput(t, ctx, input, time.Minute)
			return nativeSAMLIDPEvidence(input.Now), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	admission, err = admission.WithLinkedRecipientPolicy("users")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0xa4}, 32)
	signer, err := capability.NewHMACSHA256Signer("idp-confirmation-fixture", key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(key)
	if err != nil {
		t.Fatal(err)
	}
	const issuerName = "https://identity.example.test"
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: issuerName, ID: "idp-confirmation-fixture", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	arrival, err := ssopg.NewProviderSAMLIDPArrivalService(admission, ssopg.ProviderSAMLIDPArrivalConfig{
		ActorID: "native-saml-arrival", PolicyID: "saml-idp-policy", PolicyVersion: 1, GlobalAuthorityID: "organization-tests",
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: 30 * time.Second,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0xc1}},
			QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: idpFixtureQueryPolicy{}}},
		Capability: capabilitypg.IssuerConfig{
			Crypto: capability.ServiceConfig{Issuer: issuerName, Signer: signer, Resolver: keys,
				Clock: func() time.Time { return time.Now().UTC() }, Limits: capability.DefaultLimits()},
			Audience: "identity", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {0xc2}}, PreparationTimeout: time.Second,
		},
		KeyReference: x.enable.config.KeyReference, CurrentConfirmationKey: 1,
		ConfirmationKeys: map[uint32][32]byte{1: {0xc3}}, AuditRetentionPolicyVersion: 1,
	})
	if err != nil {
		t.Fatal("compose genuine native arrival", err)
	}
	lookup, err := session.NewDigestKey(1, bytes.Repeat([]byte{0xd1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, bytes.Repeat([]byte{0xd2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour,
		IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := ssopg.NewProviderSAMLIDPConfirmationService(arrival, ssopg.ProviderSAMLIDPConfirmationConfig{
		Audience: "native-saml-idp-app", Session: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second},
		Issuer:  session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie},
		CSRFKey: csrfKey, Remember: remember,
	})
	if err != nil {
		t.Fatal("compose native confirmation without claiming its command", err)
	}
	var existingSessions int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization_sessions.sessions`).Scan(&existingSessions); err != nil {
		t.Fatal("read the original session count", err)
	}
	pending, err := arrival.Prepare(f.ctx, x.request())
	if err != nil || pending.Outcome != identity.CommitOutcomeCommitted || pending.CommandID == "" {
		t.Fatal("commit the original IdP-initiated arrival", err)
	}
	browser, form, expiry, ok := pending.TakeConfirmation()
	if !ok || browser.Token() == form.Token() || !time.Now().Before(expiry) {
		t.Fatal("take the original independent browser and form pair")
	}
	request := ssopg.SAMLIDPConfirmationRequest{TenantID: tenant, ProviderID: x.profile.ProviderID, PendingID: pending.CommandID,
		Origin: x.profile.TrustedOrigin, Browser: browser, Form: form}
	if err := ssopg.CheckSAMLIDPConfirmationInputForTest(f.ctx, arrival, request); err != nil {
		t.Fatal("authenticate the genuine original pending custody", err)
	}
	return nativeSAMLIDPConfirmationFixture{arrival: arrival, confirmation: confirmation, pending: pending, request: request,
		existingSessions: existingSessions, verifications: &verifications}
}
