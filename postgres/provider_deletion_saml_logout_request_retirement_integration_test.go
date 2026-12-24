//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

type settledSAMLLogoutRequestRetirer interface {
	RetireSettledSAMLLogoutRequest(context.Context, *ssopg.ProviderSAMLLogoutRedirectService, sso.ProviderID, organization.CascadeID, identity.CommandID) error
}

func TestNativeProviderDeletionRetiresSettledSAMLLogoutRelayStateOnlyWithRelayComposition(t *testing.T) {
	assertNativeSAMLLogoutRelayState(t, false, func(ctx context.Context, relay *ssopg.ProviderSAMLLogoutRedirectService,
		profile ssopg.StaticSAMLLoginProfile, key *rsa.PrivateKey, start ssopg.ProviderSAMLLogoutRedirectResult, handle string,
	) {
		status := saml.LogoutPOSTStatus{Code: saml.LogoutStatusSuccess}
		input := nativeSAMLLogoutResponseInput(t, profile, key, status, "_native-saml-relay-retirement-response", "_"+string(start.Completion.Binding.CommandID), time.Now())
		settled, err := relay.SettleResponseWithRelayState(ctx, input, []string{handle})
		if err != nil || settled.Outcome != ssopg.SAMLLogoutResponseSettled || settled.LocalRevocation != start.LocalRevocation {
			t.Fatal("settle the original RelayState request and native local logout", err)
		}
	}, func(x *nativeSAMLCallbackFixture, withoutRelay, relay *ssopg.ProviderSAMLLogoutRedirectService, start identity.CommandID) {
		f, profile := x.start.start.enable.f, x.start.profiles[0]
		ctx := f.ctx
		installNativeProviderDeletionHistory(t, f, false)
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 826, ValidationVersion: 827})
		admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
		deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
		if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("delete the exact RelayState provider after its settled response", err)
		}
		var before, after []byte
		defer func() { clear(before); clear(after) }()
		const custody = `SELECT jsonb_build_array(to_jsonb(r),to_jsonb(t)) FROM sso_providers.saml_logout_requests r
 JOIN sso_providers.saml_logout_responses t USING(tenant_id,request_id) WHERE r.tenant_id=$1 AND r.start_command_id=$2`
		raw := nativeSAMLRetirementIDBytes(t, string(start))
		tenant := string(x.start.start.config.TenantID)
		if err := f.pool.Raw().QueryRow(ctx, custody, tenant, raw).Scan(&before); err != nil {
			t.Fatal("retain the original RelayState envelope and signed receipt", err)
		}
		if err := admin.RetireSettledSAMLLogoutRequest(ctx, withoutRelay, profile.ProviderID, deleted.Cascade.CascadeID, start); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("caller composition without RelayState did not protect the stored RelayState request", err)
		}
		if err := f.pool.Raw().QueryRow(ctx, custody, tenant, raw).Scan(&after); err != nil || !bytes.Equal(before, after) {
			t.Fatal("settled RelayState custody or receipt changed after refusal", err)
		}
		// The RelayState-selected composition retires it; its capability
		// was consumed by the settlement.
		for attempt := range 2 {
			if err := admin.RetireSettledSAMLLogoutRequest(ctx, relay, profile.ProviderID, deleted.Cascade.CascadeID, start); err != nil {
				t.Fatal("retire and repeat the settled RelayState request", attempt, err)
			}
		}
		var erased bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT r.request_envelope IS NULL AND r.retired_at IS NOT NULL
 AND EXISTS(SELECT 1 FROM sso_providers.saml_logout_responses t WHERE t.tenant_id=r.tenant_id AND t.request_id=r.request_id)
 FROM sso_providers.saml_logout_requests r WHERE r.tenant_id=$1 AND r.start_command_id=$2`, tenant, raw).Scan(&erased); err != nil || !erased {
			t.Fatal("the settled RelayState request was not erased with its receipt kept", err)
		}
	})
}

func TestNativeProviderDeletionRetiresOnlySettledSAMLLogoutRequest(t *testing.T) {
	for _, mode := range []string{"settled-provider-failure", "settled-app-clock-ahead", "pending", "current-hold", "frozen-hold"} {
		t.Run(mode, func(t *testing.T) {
			var logoutClockOffset time.Duration
			if mode == "settled-app-clock-ahead" {
				logoutClockOffset = 4 * time.Second
			}
			x := newNativeSAMLRequestRetirementFixture(t, logoutClockOffset)
			f, profile := x.callback.start.start.enable.f, x.callback.start.profiles[0]
			ctx := f.ctx
			start := x.started.Completion.Binding.CommandID
			rawStart := nativeSAMLRetirementIDBytes(t, string(start))
			requestID := "_" + string(start)
			if mode != "pending" {
				settled, err := x.service.SettleResponse(ctx, x.response)
				if _, disclosed := settled.FinalRedirect(); err != nil || disclosed || settled.Outcome != ssopg.SAMLLogoutResponseProviderFailure ||
					settled.LocalRevocation != x.started.LocalRevocation || settled.Status != x.status {
					t.Fatal("acknowledge one genuine signed provider failure without asserting upstream session termination", err)
				}
				replayed, err := x.service.SettleResponse(ctx, x.response)
				if _, disclosed := replayed.FinalRedirect(); err != nil || disclosed || replayed.Outcome != ssopg.SAMLLogoutResponseReplayed ||
					replayed.LocalRevocation != x.started.LocalRevocation || replayed.Status != x.status {
					t.Fatal("recover the exact original signed response receipt before deletion", err)
				}
			}
			if logoutClockOffset > 0 {
				var settledBeforeAppIssue bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT s.settled_at<r.issued_at FROM sso_providers.saml_logout_requests r
 JOIN sso_providers.saml_logout_responses s USING(tenant_id,request_id) WHERE r.tenant_id=$1 AND r.request_id=$2`,
					x.record.TenantID, requestID).Scan(&settledBeforeAppIssue); err != nil || !settledBeforeAppIssue {
					t.Fatal("native receipt must settle on the database clock before the application's recorded issue time", err)
				}
			}
			var original []byte
			var retained, settled bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(r),
 r.organization_id=$3 AND r.provider_id=$4 AND r.start_command_id=$5 AND r.start_purpose='identity.sso.saml-logout-start'
 AND octet_length(r.request_envelope)>0,
 EXISTS(SELECT 1 FROM sso_providers.saml_logout_responses s WHERE (s.tenant_id,s.request_id)=(r.tenant_id,r.request_id))
 FROM sso_providers.saml_logout_requests r WHERE r.tenant_id=$1 AND r.request_id=$2`,
				x.record.TenantID, requestID, profile.OrganizationID, profile.ProviderID, rawStart).Scan(&original, &retained, &settled); err != nil || !retained || settled != (mode != "pending") {
				t.Fatal("retain the genuine original outbound request and only its actual signed settlement", err)
			}
			defer clear(original)
			installNativeProviderDeletionHistory(t, f, false)
			// Composed subject custody includes its retirement migration.
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 832, ValidationVersion: 833})
			installSSOSubjectRetirementBasis(t, f, "organization_sessions", 834)
			setHold := func(held bool) {
				t.Helper()
				if tag, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=$4,deletion_legal_hold_version=deletion_legal_hold_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, x.record.TenantID, profile.OrganizationID, profile.ProviderID, held); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("set provider retention policy without writing a deletion or settlement outcome", err)
				}
			}
			if mode == "frozen-hold" {
				setHold(true)
			}
			admin := nativeProviderDeletionService(t, x.callback.start.start.enable.base, false)
			deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
			if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("commit real provider deletion after original local logout and optional signed settlement", err)
			}
			if mode == "frozen-hold" {
				setHold(false)
			} else if mode == "current-hold" {
				setHold(true)
			}
			rawCascade := nativeSAMLRetirementIDBytes(t, string(deleted.Cascade.CascadeID))
			var fenced, unchanged bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=c.cascade_id AND p.metadata_version=c.aggregate_version AND c.generation=1 AND c.state='pending'
 AND p.deletion_legal_hold=$6 AND c.legal_hold=$7
 AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),to_jsonb(r)=$5::jsonb
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
 JOIN sso_providers.saml_logout_requests r ON (r.tenant_id,r.organization_id,r.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 WHERE p.tenant_id=$1 AND p.provider_id=$2 AND c.cascade_id=$3 AND r.request_id=$4`,
				x.record.TenantID, profile.ProviderID, rawCascade, requestID, original, mode == "current-hold", mode == "frozen-hold").Scan(&fenced, &unchanged); err != nil || !fenced || !unchanged {
				t.Fatal("prove exact deletion, independent hold authorities and unchanged original request custody", err)
			}
			readPreserved := func() []byte {
				t.Helper()
				var state []byte
				if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'response',(SELECT to_jsonb(s) FROM sso_providers.saml_logout_responses s WHERE s.tenant_id=$1 AND s.request_id=$2),
 'command',(SELECT to_jsonb(c) FROM identity.commands c WHERE c.command_id=$3),
 'claim',(SELECT to_jsonb(g) FROM identity.identity_command_id_claims g WHERE g.command_id=$3),
 'request_key',(SELECT to_jsonb(k) FROM identity.request_key_mappings k WHERE k.command_id=$3),
 'revocation',(SELECT to_jsonb(v) FROM organization_sessions.session_revocations v WHERE v.command_id=$3),
 'subject',(SELECT to_jsonb(s) FROM sso_providers.saml_logout_subjects s WHERE s.tenant_id=$1 AND s.session_id=$4),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a WHERE a.action='identity.sso.logout_saml'),
 'local_events',(SELECT jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text) FROM outbox_messages o WHERE o.topic='session.revoked.v1'),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$5),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$6),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$6),
 'terminal_events',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))`,
					x.record.TenantID, requestID, rawStart, x.record.SessionID, profile.ProviderID, rawCascade).Scan(&state); err != nil {
					t.Fatal("observe immutable settlement, local logout, audit/event and pending deletion ownership", err)
				}
				return state
			}
			preserved := readPreserved()
			defer clear(preserved)
			retirer, ok := any(admin).(settledSAMLLogoutRequestRetirer)
			if !ok {
				t.Fatal("native deletion cannot retire encrypted settled no-RelayState SAML logout request custody while preserving its receipt parent")
			}
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 826, ValidationVersion: 827})
			assertPreserved := func() {
				t.Helper()
				after := readPreserved()
				defer clear(after)
				if !bytes.Equal(preserved, after) {
					t.Fatal("request retirement changed the signed receipt, native local logout, original audit/event or deletion consumers")
				}
				x.assertRevoked()
			}
			if mode != "settled-provider-failure" && mode != "settled-app-clock-ahead" {
				if err := retirer.RetireSettledSAMLLogoutRequest(ctx, x.service, profile.ProviderID, deleted.Cascade.CascadeID, start); !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("pending settlement or a current/frozen hold permitted request retirement", err)
				}
				var intact bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(r) @> $3::jsonb
 FROM sso_providers.saml_logout_requests r WHERE r.tenant_id=$1 AND r.request_id=$2`, x.record.TenantID, requestID, original).Scan(&intact); err != nil || !intact {
					t.Fatal("refused retirement changed original outbound custody", err)
				}
				assertPreserved()
				return
			}
			var firstTerminal []byte
			defer func() { clear(firstTerminal) }()
			assertSSODrain(t, f.pool, string(x.record.TenantID), string(profile.OrganizationID), string(profile.ProviderID), string(deleted.Cascade.CascadeID), "saml-logout-request", true)
			listRequests := func() ssopg.ProviderDeletionSAMLLogoutRequestPage {
				t.Helper()
				page, err := withFixtureSSOCustody(t, admin, f.pool).ListProviderDeletionSAMLLogoutRequests(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, "", 64)
				if err != nil {
					t.Fatal("list the deleted provider's logout requests", err)
				}
				return page
			}
			if _, err := withFixtureSSOCustody(t, admin, f.pool).ListProviderDeletionSAMLLogoutRequests(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, "", 64); !errors.Is(err, sso.ErrUnavailable) {
				t.Fatal("the request inventory read without its index", err)
			}
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestDeletionInventoryMigrationSource{Version: 840})
			if _, err := withFixtureSSOCustody(t, admin, f.pool).ListProviderDeletionSAMLLogoutRequests(ctx, profile.ProviderID, organization.CascadeID(x.started.Completion.Binding.CommandID), 1, "", 64); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("the request inventory read under a foreign cascade", err)
			}
			if _, err := withFixtureSSOCustody(t, nativeProviderDeletionService(t, x.callback.start.start.enable.base, true), f.pool).ListProviderDeletionSAMLLogoutRequests(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, "", 64); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("the request inventory read without deletion authority", err)
			}
			if page := listRequests(); len(page.Requests) != 1 || page.NextAfter != "" || page.Requests[0] != (ssopg.ProviderDeletionSAMLLogoutRequest{StartCommandID: start, Settled: true}) {
				t.Fatal("the request inventory did not list the settled request", page)
			}
			for attempt := range 2 {
				started := time.Now()
				if err := retirer.RetireSettledSAMLLogoutRequest(ctx, x.service, profile.ProviderID, deleted.Cascade.CascadeID, start); err != nil {
					t.Fatal("retire and repeat exactly one already settled outbound request", err)
				}
				t.Logf("RetireSettledSAMLLogoutRequest attempt=%d elapsed=%s; includes current admin, PostgreSQL and commit when applicable; excludes fixture setup and assertions", attempt+1, time.Since(started))
				var terminal []byte
				var retired, parentPreserved, publishedOnce bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT
 r.request_envelope IS NULL AND isfinite(r.retired_at) AND octet_length(r.retirement_command_id)=16 AND r.retirement_cascade_id=$4,
 to_jsonb(r) @> ($3::jsonb-'request_envelope'),
 (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.saml-logout-request.retire' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.saml_logout_request.retired.v1'),to_jsonb(r)
 FROM sso_providers.saml_logout_requests r WHERE r.tenant_id=$1 AND r.request_id=$2`, x.record.TenantID, requestID, original, rawCascade).
					Scan(&retired, &parentPreserved, &publishedOnce, &terminal); err != nil || !retired || !parentPreserved || !publishedOnce {
					t.Fatal("retirement did not erase only encrypted request custody, retain its parent, and publish once", err)
				}
				if attempt == 0 {
					firstTerminal = terminal
				} else {
					same := bytes.Equal(firstTerminal, terminal)
					clear(terminal)
					if !same {
						t.Fatal("exact retirement retry replaced original terminal correlation")
					}
				}
				assertPreserved()
			}
			assertSSODrain(t, f.pool, string(x.record.TenantID), string(profile.OrganizationID), string(profile.ProviderID), string(deleted.Cascade.CascadeID), "saml-logout-request", false)
			if page := listRequests(); len(page.Requests) != 1 || page.Requests[0] != (ssopg.ProviderDeletionSAMLLogoutRequest{StartCommandID: start, Settled: true, Retired: true}) {
				t.Fatal("the request inventory did not report the retirement", page)
			}
		})
	}
}

type nativeSAMLRequestRetirementFixture struct {
	callback      *nativeSAMLCallbackFixture
	service       *ssopg.ProviderSAMLLogoutRedirectService
	started       ssopg.ProviderSAMLLogoutRedirectResult
	response      ssopg.ProviderSAMLLogoutResponseRequest
	status        saml.LogoutPOSTStatus
	record        session.SessionSpec
	issuance      identity.CommandID
	assertRevoked func()
}

// The existing assertion-only fixture does not return its live native owners.
// Keep this setup bounded to that same callback/start path and reuse its wire
// fixtures; extracting that shared fixture belongs in a separate coherent edit.
func newNativeSAMLRequestRetirementFixture(t *testing.T, logoutClockOffset time.Duration) nativeSAMLRequestRetirementFixture {
	t.Helper()
	return newNativeSAMLRequestRetirementFixtureWithLife(t, logoutClockOffset, 0)
}

// newNativeSAMLRequestRetirementFixtureWithLife issues the outbound request
// with a shortened window when life is nonzero.
func newNativeSAMLRequestRetirementFixtureWithLife(t *testing.T, logoutClockOffset, life time.Duration) nativeSAMLRequestRetirementFixture {
	t.Helper()
	spKey, bundle := nativeSAMLLogoutSigningBundle(t)
	defer clear(bundle)
	idpKey, certificate := nativeSAMLLogoutTestCertificate(t)
	x := newNativeSAMLCallbackFixtureWithStart(t, newSAMLStartFixtureWithBundle(t, bundle, certificate))
	f, cfg := x.start.start.enable.f, x.start.start.config
	ctx := f.ctx
	revocation, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
		Base: sessionpg.MigrationSource{Schema: cfg.Session.Schema, Version: 20}, Version: 370,
	}, Version: 432}).Load(ctx)
	if err != nil || len(revocation) != 3 || revocation[2].Version() != 432 {
		t.Fatal("load the exact native revocation tail", err)
	}
	installSAMLIDPStorage(t, f, migrationList(revocation[2:]))
	installSAMLIDPStorage(t, f, sessionpg.SSOSAMLLogoutStartMigrationSource{Schema: cfg.Session.Schema,
		Version: 433, ValidationVersion: 434, PreviousConstraint: "session_revocations_purpose_check"})
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectMigrationSource{Version: 435})
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestMigrationSource{Version: 436})
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutResponseMigrationSource{Version: 437})
	custody, err := ssopg.NewSAMLLogoutSubjectCustody(ssopg.SAMLLogoutSubjectCustodyConfig{
		KeyReference: cfg.KeyReference, CurrentMatchKey: 1, MatchKeys: map[uint32][32]byte{1: {0xa2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	const index = "native-original-saml-logout-index"
	completion, err := ssopg.NewProviderSAMLLoginCompletionServiceWithLogoutSubject(x.start.start.service, ssopg.ProviderSAMLLoginCompletionConfig{
		Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: x.csrf,
		Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: x.lookup, TokenSize: 32, Cookie: cookie},
	}, func(_ context.Context, in ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedLoginResponse, error) {
		const format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		until := in.Now.Add(time.Minute)
		return ssopg.SAMLVerifiedLoginResponse{
			Evidence: ssopg.SAMLVerifiedResponse{ResponseID: nativeSAMLCallbackResponseID, AssertionID: nativeSAMLCallbackAssertionID,
				ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: format, SessionIndex: index, AssertionExpiresAt: until, ValidUntil: until},
			LogoutSubject: ssopg.SAMLLogoutSubject{ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: format, SessionIndex: index,
				NameQualifier: in.IdentityProviderEntityID, SPNameQualifier: in.SPEntityID},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	completion, err = completion.WithLogoutSubjectCustody(custody)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("issue the original native SAML session and encrypted subject custody", err)
	}
	record, err := issued.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := issued.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	organizations, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	selection := sessionpg.SSOSAMLSessionAdmission{Profile: sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: cfg.GlobalAuthorityID,
		PolicyNamespace: "users", Audience: record.Audience, AuthenticationMethod: "sso-saml", CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}, Authority: organizations}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: record.Audience, LookupKeys: []session.DigestKey{x.lookup},
		Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond}
	reader, err := sessionpg.NewSelectedSessionServiceWithSSOSAML(f.pool, sessionpg.SelectedSessionServiceConfig{Repository: cfg.Session, Validation: validation}, selection, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := kernel.CommandQueryPolicy{Authorization: nativeSAMLLogoutStartPolicy{tenant: record.TenantID, user: record.UserID}, Clock: clock.System{}, PolicyVersion: 1}
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &policy, &policy
	cfg.RequestKeys, err = kernel.NewRequestKeyConfig("native-sso-login", [32]byte{0xaa}, policy)
	if err != nil {
		t.Fatal(err)
	}
	logoutClock := clock.Clock(clock.System{})
	router := x.start.router
	if logoutClockOffset != 0 {
		logoutClock = nativeSAMLLogoutOffsetClock{offset: logoutClockOffset}
		router, err = ssopg.NewProviderRouter(f.pool, ssopg.ProviderRouterConfig{Clock: logoutClock, Envelope: cfg.Envelope,
			MaximumDuration: 3 * time.Second, Lifetime: 8 * time.Second, PolicyVersion: 1, MaximumProviders: 4})
		if err != nil {
			t.Fatal(err)
		}
		router, err = router.WithProtocolRegistry()
		if err != nil {
			t.Fatal(err)
		}
		router, err = router.WithSAMLRouteValidation(saml.ValidateSPSigningCredential)
		if err != nil {
			t.Fatal(err)
		}
	}
	login, err := ssopg.NewProviderLoginServiceWithSAML(router, cfg, x.start.profiles, x.start.sign)
	if err != nil {
		t.Fatal(err)
	}
	local, err := ssopg.NewProviderSAMLLogoutService(login, ssopg.ProviderSAMLLogoutConfig{
		Session: validation, Admission: selection, CSRFKeys: []session.CSRFKey{x.csrf}, FinalRedirectAllowlist: []string{nativeLogoutFinalRedirect}})
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "https://identity-provider.example.test/slo?x=retained"
	profile := x.start.profiles[0]
	service, err := local.WithProviderRedirect(custody, []ssopg.ProviderSAMLLogoutRedirectProfile{
		{Provider: profile, IdentityProviderEntityID: nativeSAMLCallbackIssuer, Endpoint: endpoint},
	})
	if err != nil {
		t.Fatal(err)
	}
	if life > 0 {
		service = ssopg.ShortenSAMLLogoutRequestLifeForTest(service, life)
	}
	key, err := identity.NewIdempotencyKey([]byte("native-deletion-settled-saml-request"))
	if err != nil {
		t.Fatal(err)
	}
	started, err := service.Start(ctx, ssopg.ProviderLogoutStartRequest{ProviderID: string(profile.ProviderID), IdempotencyKey: key, FinalRedirect: nativeLogoutFinalRedirect},
		ssopg.ProviderLogoutBrowser{Session: authentication.NewBearerCredential(bearer), CSRF: issued.CSRF, Origin: cfg.Origin})
	redirect, disclosed := started.ProviderRedirect()
	if err != nil || !disclosed || started.LocalOnly || started.Completion.Outcome != identity.CommitOutcomeCommitted ||
		!started.LocalRevocation.Committed || started.LocalRevocation.SessionID != record.SessionID || started.LocalRevocation.Version != record.Version+1 {
		t.Fatal("commit local revocation before reserving the original outbound request", err)
	}
	requestID := "_" + string(started.Completion.Binding.CommandID)
	assertNativeSAMLLogoutWire(t, redirect, spKey, requestID, endpoint, index)
	assertRevoked := func() {
		t.Helper()
		if current, err := reader.Get(ctx, nativeProviderLogoutGetRequest(t, record.TenantID, bearer)); err != nil || current.Authenticated {
			t.Fatal("original native SAML cookie must remain locally revoked", err)
		}
	}
	assertRevoked()
	status := saml.LogoutPOSTStatus{Code: saml.LogoutStatusResponder, Subcode: saml.LogoutStatusRequestDenied}
	return nativeSAMLRequestRetirementFixture{callback: x, service: service, started: started, record: record, status: status, issuance: issued.Completion.Binding.CommandID,
		response: nativeSAMLLogoutResponseInput(t, profile, idpKey, status, "_native-deletion-settled-response", requestID, logoutClock.Now()), assertRevoked: assertRevoked}
}

type nativeSAMLLogoutOffsetClock struct {
	clock.System
	offset time.Duration
}

func (c nativeSAMLLogoutOffsetClock) Now() time.Time { return c.System.Now().Add(c.offset) }
