//go:build integration

package postgres_test

import (
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// An OIDC or OAuth2 sign-in whose callback Work failed after its claim
// (known noncommit, dependency failure) keeps its login row pending. After
// provider deletion the unstarted basis refuses it definitely, never as
// Unavailable, and the reconciled basis retires it so the sso drain clears.
func TestNativeProviderDeletionRetiresReconciledOIDCAndOAuth2Login(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2"} {
		t.Run(protocol, func(t *testing.T) {
			var f *orgFixture
			var tenant, purpose string
			var start identity.CommandID
			var provider sso.ProviderID
			var service *ssopg.ProviderService
			var login *ssopg.ProviderLoginService
			var callback func() (identity.CommitOutcome, error)
			if protocol == "oidc" {
				x := newNativeCallbackJourneyFixture(t, "success")
				f, tenant, purpose = x.start.enable.f, string(x.start.config.TenantID), "identity.sso.oidc-callback"
				installNativeProviderDeletionHistory(t, f, true)
				parsed, err := identity.ParseCommandID(x.started.TransactionID)
				if err != nil {
					t.Fatal(err)
				}
				start, provider, login = parsed, sso.ProviderID(x.started.ProviderID), x.start.service
				service = nativeProviderDeletionService(t, x.start.enable.base, false)
				callback = func() (identity.CommitOutcome, error) {
					got, err := x.completion.SigninCallback(f.ctx, x.request)
					return got.Completion.Outcome, err
				}
			} else {
				x := newNativeOAuth2JourneyFixture(t, "success")
				f, tenant, purpose = x.start.enable.f, string(x.start.config.TenantID), "identity.sso.oauth-callback"
				installNativeProviderDeletionHistory(t, f, false)
				parsed, err := identity.ParseCommandID(x.startedID)
				if err != nil {
					t.Fatal(err)
				}
				start, provider, login = parsed, x.start.profile.ProviderID, x.start.service
				service = nativeProviderDeletionService(t, x.start.enable.base, false)
				callback = func() (identity.CommitOutcome, error) {
					got, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
					return got.Completion.Outcome, err
				}
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION organization_sessions.fixture_callback_issuance_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.tenant_id::text=TG_ARGV[0] AND NEW.purpose=TG_ARGV[1] THEN
  RAISE EXCEPTION USING ERRCODE='P0001', MESSAGE='fixture refuses callback session issuance';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER fixture_callback_issuance_failure BEFORE INSERT ON organization_sessions.session_issuances
 FOR EACH ROW EXECUTE FUNCTION organization_sessions.fixture_callback_issuance_failure('`+tenant+`','`+purpose+`')`); err != nil {
				t.Fatal(err)
			}
			outcome, callbackErr := callback()
			if callbackErr == nil || outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("the callback did not fail as known noncommit", outcome, callbackErr)
			}
			var versionText, org string
			var pending bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT provider_version::text,organization_id,completed_at IS NULL FROM sso_providers.login_transactions
 WHERE tenant_id=$1 AND start_command_id=$2`, tenant, string(start)).Scan(&versionText, &org, &pending); err != nil || !pending {
				t.Fatal("the failed callback must leave its login pending", err)
			}
			version, err := strconv.ParseUint(versionText, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
			if err != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("delete the provider", err)
			}
			cascade := deleted.Cascade.CascadeID
			assertSSODrain(t, f.pool, tenant, org, string(provider), string(cascade), "login-transaction", true)
			if err := service.RetireUnstartedProviderLogin(f.ctx, login, provider, cascade, start); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("the unstarted basis did not refuse a reconciled callback definitely", err)
			}
			for attempt := range 2 {
				if err := service.RetireReconciledProviderLogin(f.ctx, login, provider, cascade, start); err != nil {
					t.Fatal("retire and repeat the reconciled login", attempt, err)
				}
			}
			var retired, audited bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT completed_at IS NOT NULL AND verifier_envelope IS NULL,
 (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.provider-login.retire-reconciled' AND outcome=1)
 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND start_command_id=$2`, tenant, string(start)).Scan(&retired, &audited); err != nil || !retired || !audited {
				t.Fatal("the reconciled login was not retired once with its audit", err)
			}
			assertSSODrain(t, f.pool, tenant, org, string(provider), string(cascade), "login-transaction", false)
		})
	}
}
