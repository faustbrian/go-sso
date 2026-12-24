//go:build integration

package postgres_test

import (
	"context"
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
)

// A SAML subject whose user never logged out is retired once its session
// ends: revoked by the deletion session consumer or any other revocation,
// or past its absolute expiry. An unexpired, unrevoked one is refused by
// both bases. After retirement the sso drain no longer lists the subject.
func TestNativeProviderDeletionRetiresSAMLLogoutSubjectAfterSessionEnd(t *testing.T) {
	for _, mode := range []string{"deletion-revoked", "otherwise-revoked", "expired", "unexpired-unrevoked"} {
		t.Run(mode, func(t *testing.T) {
			start := newSAMLStartFixture(t)
			f := start.start.enable.f
			x := newNativeSAMLCallbackFixtureForLinkedUser(t, start, "owner")
			loginConfig := x.start.start.config
			ctx := f.ctx
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectMigrationSource{Version: 435})
			custody, err := ssopg.NewSAMLLogoutSubjectCustody(ssopg.SAMLLogoutSubjectCustodyConfig{
				KeyReference: loginConfig.KeyReference, CurrentMatchKey: 1, MatchKeys: map[uint32][32]byte{1: {0xa2}},
			})
			if err != nil {
				t.Fatal(err)
			}
			cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal(err)
			}
			completion, err := ssopg.NewProviderSAMLLoginCompletionServiceWithLogoutSubject(x.start.start.service, ssopg.ProviderSAMLLoginCompletionConfig{
				Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: x.csrf,
				Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: x.lookup, TokenSize: 32, Cookie: cookie},
			}, func(_ context.Context, in ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedLoginResponse, error) {
				const format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
				const index = "native-session-end-subject-index"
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
			if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("issue the original SAML session with subject custody", err)
			}
			exact, err := issued.Issuance.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			issuance := issued.Completion.Binding.CommandID
			profile := x.start.profiles[0]
			tenant := string(exact.TenantID)
			if mode == "deletion-revoked" || mode == "otherwise-revoked" {
				revocations, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
					Base: sessionpg.MigrationSource{Schema: loginConfig.Session.Schema, Version: 20}, Version: 370,
				}, Version: 436}).Load(ctx)
				if err != nil || len(revocations) != 3 {
					t.Fatal("load the native one-session revocation journal", err)
				}
				installSAMLIDPStorage(t, f, migrationList(revocations[2:]))
			}
			if mode == "deletion-revoked" {
				installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
					Schema: loginConfig.Session.Schema, Version: 437, ValidationVersion: 438, PreviousConstraint: "session_revocations_purpose_check",
				})
			}
			if mode == "otherwise-revoked" {
				// A real revocation outside the deletion consumer: the user's own
				// SAML local logout through the session owner, retired here by
				// the revoked basis rather than the logout basis.
				installSAMLIDPStorage(t, f, sessionpg.SSOSAMLLogoutStartMigrationSource{Schema: loginConfig.Session.Schema,
					Version: 437, ValidationVersion: 438, PreviousConstraint: "session_revocations_purpose_check"})
				localLogoutSAMLSession(t, x, loginConfig, issued, exact)
			}
			installNativeProviderDeletionHistory(t, f, false)
			admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
			deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
			if err != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("delete the SAML provider with the live subject", err)
			}
			cascade := deleted.Cascade.CascadeID
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 826, ValidationVersion: 827})
			if mode == "unexpired-unrevoked" {
				// Readiness refuses a half-applied basis migration, while the
				// old custody check still demands a local logout command.
				steps, err := (ssopg.SAMLLogoutSubjectRetirementBasisMigrationSource{Version: 828, ValidationVersion: 829}).Load(ctx)
				if err != nil || len(steps) != 2 {
					t.Fatal(err)
				}
				if _, err := f.pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
					t.Fatal(err)
				}
				installSAMLIDPStorage(t, f, sessionpg.SessionRevocationFinalMigrationSource{Schema: loginConfig.Session.Schema, Version: 830})
				if err := withFixtureSSOCustodyUnchecked(t, admin, f.pool).CheckProviderDeletionSSOCustodyReadiness(ctx); !errors.Is(err, sso.ErrUnavailable) {
					t.Fatal("readiness accepted a half-applied retirement basis", err)
				}
				if _, err := f.pool.Raw().Exec(ctx, steps[1].UpSQL()); err != nil {
					t.Fatal(err)
				}
			} else {
				installSSOSubjectRetirementBasis(t, f, loginConfig.Session.Schema, 828)
			}
			drain := func(want bool) {
				t.Helper()
				assertSSODrain(t, f.pool, tenant, string(profile.OrganizationID), string(profile.ProviderID), string(cascade), "saml-logout-subject", want)
			}
			drain(true)
			revoked := func() error { return admin.RetireRevokedSAMLLogoutSubject(ctx, profile.ProviderID, cascade, issuance) }
			expired := func() error { return admin.RetireExpiredSAMLLogoutSubject(ctx, profile.ProviderID, cascade, issuance) }
			var retire func() error
			switch mode {
			case "deletion-revoked":
				receipt, err := admin.ApplyProviderDeletionSession(ctx, profile.ProviderID, cascade, deleted.Cascade.Generation, issuance)
				if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("revoke the session through the deletion session consumer", err)
				}
				retire = revoked
			case "otherwise-revoked":
				// Without an enabled final-revocation trigger the proof could be
				// undone: readiness and the revoked retirement both refuse.
				schema := loginConfig.Session.Schema
				for name, statement := range map[string][2]string{
					"disabled": {`ALTER TABLE ` + schema + `.sessions DISABLE TRIGGER keep_session_revocation_final`,
						`ALTER TABLE ` + schema + `.sessions ENABLE TRIGGER keep_session_revocation_final`},
					"missing": {`DROP TRIGGER keep_session_revocation_final ON ` + schema + `.sessions`,
						`CREATE TRIGGER keep_session_revocation_final BEFORE UPDATE OF state ON ` + schema + `.sessions FOR EACH ROW EXECUTE FUNCTION ` + schema + `.keep_session_revocation_final()`},
				} {
					if _, err := f.pool.Raw().Exec(ctx, statement[0]); err != nil {
						t.Fatal(name, err)
					}
					if err := withFixtureSSOCustodyUnchecked(t, admin, f.pool).CheckProviderDeletionSSOCustodyReadiness(ctx); !errors.Is(err, sso.ErrUnavailable) {
						t.Fatal("readiness accepted a final-revocation trigger that is", name, err)
					}
					if err := revoked(); !errors.Is(err, sso.ErrUnavailable) {
						t.Fatal("the revoked retirement ran with the final-revocation trigger", name, err)
					}
					if _, err := f.pool.Raw().Exec(ctx, statement[1]); err != nil {
						t.Fatal(name, err)
					}
				}
				drain(true)
				retire = revoked
			case "expired":
				// The subject's expiry is the session's absolute expiry; backdate
				// it in test SQL past the immutability guard.
				if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE sso_providers.saml_logout_subjects DISABLE TRIGGER guard_saml_logout_subject_retirement;
UPDATE sso_providers.saml_logout_subjects SET issued_at=issued_at-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id='`+tenant+`' AND session_id='`+exact.SessionID+`';
ALTER TABLE sso_providers.saml_logout_subjects ENABLE TRIGGER guard_saml_logout_subject_retirement`); err != nil {
					t.Fatal(err)
				}
				if err := revoked(); !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("an expired but unrevoked session passed the revocation proof", err)
				}
				// Work rechecks expiry: an expiry pushed into the future after
				// the pre-check, before the write, leaves the subject retained.
				if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.unexpire_subject() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.purpose='identity.sso.saml-logout-subject.retire-expired' THEN
  SET LOCAL session_replication_role=replica;
  UPDATE sso_providers.saml_logout_subjects SET expires_at=clock_timestamp()+interval '1 hour' WHERE tenant_id=NEW.tenant_id::text;
  SET LOCAL session_replication_role=origin;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER unexpire_subject AFTER INSERT ON identity.identity_command_id_claims FOR EACH ROW EXECUTE FUNCTION public.unexpire_subject()`); err != nil {
					t.Fatal(err)
				}
				if raced := expired(); !errors.Is(raced, sso.ErrConflict) {
					t.Fatal("the expired retirement wrote over an expiry moved forward before its Work", raced)
				}
				var retained bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT retired_at IS NULL AND subject_envelope IS NOT NULL FROM sso_providers.saml_logout_subjects WHERE tenant_id=$1 AND session_id=$2`, tenant, exact.SessionID).Scan(&retained); err != nil || !retained {
					t.Fatal("a refused expired retirement changed the subject", err)
				}
				if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER unexpire_subject ON identity.identity_command_id_claims; DROP FUNCTION public.unexpire_subject();
ALTER TABLE sso_providers.saml_logout_subjects DISABLE TRIGGER guard_saml_logout_subject_retirement;
UPDATE sso_providers.saml_logout_subjects SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id='`+tenant+`' AND session_id='`+exact.SessionID+`';
ALTER TABLE sso_providers.saml_logout_subjects ENABLE TRIGGER guard_saml_logout_subject_retirement`); err != nil {
					t.Fatal(err)
				}
				retire = expired
			default:
				if err := revoked(); !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("an active session's subject was retired as revoked", err)
				}
				if err := expired(); !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("an unexpired session's subject was retired as expired", err)
				}
				drain(true)
				return
			}
			for attempt := range 2 {
				if err := retire(); err != nil {
					t.Fatal("retire and repeat the ended session's subject", attempt, err)
				}
			}
			var retiredRight, audited bool
			action := "identity.sso.saml-logout-subject.retire-revoked"
			basis := "revoked"
			if mode == "expired" {
				action, basis = "identity.sso.saml-logout-subject.retire-expired", "expired"
			}
			if err := f.pool.Raw().QueryRow(ctx, `SELECT s.retired_at IS NOT NULL AND s.retirement_basis=$3 AND s.local_logout_command_id IS NULL
 AND s.subject_envelope IS NULL AND s.subject_digest IS NULL AND s.session_index_digest IS NULL,
 (SELECT count(*)=1 FROM audit.records WHERE action=$4 AND outcome=1)
 FROM sso_providers.saml_logout_subjects s WHERE s.tenant_id=$1 AND s.session_id=$2`, tenant, exact.SessionID, basis, action).Scan(&retiredRight, &audited); err != nil || !retiredRight || !audited {
				t.Fatal("the subject was not erased once with its basis and audit", err)
			}
			drain(false)
			// The other basis cannot claim an already retired subject.
			other := expired
			if mode == "expired" {
				other = revoked
			}
			if err := other(); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("another basis replayed over the retired subject", err)
			}
		})
	}
}

// localLogoutSAMLSession revokes the issued SAML session through the user's
// own local logout, while the provider is still installed.
func localLogoutSAMLSession(t *testing.T, x *nativeSAMLCallbackFixture, loginConfig ssopg.ProviderLoginConfig, issued ssopg.ProviderLoginCallbackResult, exact session.SessionSpec) {
	t.Helper()
	f, ctx := x.start.start.enable.f, x.start.start.enable.f.ctx
	bearer, err := issued.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	organizations, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	selection := sessionpg.SSOSAMLSessionAdmission{Profile: sessionpg.IdentifierAdmissionConfig{
		GlobalAuthorityID: loginConfig.GlobalAuthorityID, PolicyNamespace: "users", Audience: exact.Audience,
		AuthenticationMethod: "sso-saml", CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}, Authority: organizations}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: exact.Audience,
		LookupKeys: []session.DigestKey{x.lookup}, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond}
	policy := kernel.CommandQueryPolicy{Authorization: nativeSAMLLogoutStartPolicy{tenant: exact.TenantID, user: exact.UserID}, Clock: clock.System{}, PolicyVersion: 1}
	loginConfig.Coordinator.QueryPolicy, loginConfig.Coordinator.AdmissionPolicy = &policy, &policy
	loginConfig.RequestKeys.Policy = policy
	logoutKeys, err := kernel.NewRequestKeyConfig("native-sso-login", [32]byte{0xaa}, policy)
	if err != nil {
		t.Fatal(err)
	}
	login, err := ssopg.NewProviderLoginServiceWithSAML(x.start.router, loginConfig, x.start.profiles, x.start.sign)
	if err != nil {
		t.Fatal(err)
	}
	logout, err := ssopg.NewProviderSAMLLogoutServiceWithRequestKeys(login, ssopg.ProviderSAMLLogoutConfig{
		Session: validation, Admission: selection, CSRFKeys: []session.CSRFKey{x.csrf},
		FinalRedirectAllowlist: []string{nativeLogoutFinalRedirect}}, logoutKeys)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("native-session-end-local-logout"))
	if err != nil {
		t.Fatal(err)
	}
	closed, err := logout.Start(ctx, ssopg.ProviderLogoutStartRequest{ProviderID: string(x.start.profiles[0].ProviderID), IdempotencyKey: key, FinalRedirect: nativeLogoutFinalRedirect},
		ssopg.ProviderLogoutBrowser{Session: authentication.NewBearerCredential(bearer), CSRF: issued.CSRF, Origin: loginConfig.Origin})
	if err != nil || closed.Completion.Outcome != identity.CommitOutcomeCommitted || !closed.LocalRevocation.Committed || closed.LocalRevocation.SessionID != exact.SessionID {
		t.Fatal("revoke the session through the user's own local logout", err)
	}
}
