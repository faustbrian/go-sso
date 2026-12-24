//go:build integration

package postgres_test

import (
	"bytes"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func installTokenErasureOverGrantLifecycle(t *testing.T, f *orgFixture, refresh bool) {
	t.Helper()
	sources := []migrations.Source{ssopg.ProviderGrantFenceMigrationSource{Version: 356}}
	if refresh {
		erasure, err := (kernel.SSOEnterpriseGrantRefreshPreparationErasureMigrationSource{Base: f.history, Version: 355}).Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, erasure[len(erasure)-1].UpSQL()); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, ssopg.ProviderGrantRefreshMigrationSource{Version: 357, ValidationVersion: 358, ReceiptVersion: 359})
	}
	sources = append(sources, ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 360})
	for _, source := range sources {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install grant lifecycle history", err)
		}
	}
	installNativeProviderDeletionHistory(t, f, false)
	for _, source := range []migrations.Source{
		ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001},
		ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install token erasure history", err)
		}
	}
}

func nativeOAuth2GrantVersion(t *testing.T, x nativeOAuth2JourneyFixture, login ssopg.ProviderLoginCallbackResult) (session.SessionSpec, sso.TokenVersion) {
	t.Helper()
	spec, err := login.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := sso.NewTokenVersion(sso.TokenVersionSpec{TenantID: spec.TenantID, OrganizationID: x.start.profile.OrganizationID,
		ProviderID: x.start.profile.ProviderID, ProviderSubject: nativeOAuth2JourneySubject, CommandID: login.Completion.Binding.CommandID,
		CredentialGeneration: x.start.profile.CredentialGeneration, Version: 1, Purpose: sso.EnterpriseTokenPurpose})
	if err != nil {
		t.Fatal(err)
	}
	return spec, grant
}

// A grant anonymized while its revocation is in flight (fence held, provider
// called, settlement pending) settles: the provider acknowledgement counts as
// local removal already satisfied, the tombstone stays and is not deleted,
// and the receipt records the settled outcome once.
func TestNativeTokenErasureRacingInFlightRevokeSettles(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, nativeOAuth2RevokeErasedMode)
	f := x.start.enable.f
	installTokenErasureOverGrantLifecycle(t, f, false)
	login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the real enterprise grant", err)
	}
	tenant, callback := string(x.start.config.TenantID), string(login.Completion.Binding.CommandID)
	before := readProviderTokenRow(t, f, tenant, callback)
	spec, grant := nativeOAuth2GrantVersion(t, x, login)
	wire, err := login.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("revoke-racing-erasure"))
	if err != nil {
		t.Fatal(err)
	}
	input, err := sso.NewRevokeEnterpriseToken(grant, key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ssopg.NewProviderGrantRevocationService(x.completion, ssopg.ProviderGrantRevocationConfig{
		Session: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock.System{},
			MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{x.lookup}},
		Endpoints: []ssopg.ProviderGrantRevocationEndpoint{{OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID, URL: "https://provider.example.com/revoke"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Revoke(f.ctx, input, ssopg.ProviderGrantRevocationBrowser{Origin: x.start.config.Origin, Session: authentication.NewBearerCredential(wire), CSRF: login.CSRF})
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || string(got.ProviderOutcome) != "acknowledged" || !got.LocalErased || x.revokes.Load() != 1 {
		t.Fatal("an in-flight revocation did not settle over the erased grant", got.ProviderOutcome, got.LocalErased, err)
	}
	after := readProviderTokenRow(t, f, tenant, callback)
	if after.disposition != "erased" || after.ciphertext != nil || !bytes.Equal(after.digest, before.digest) || after.reason != "user-anonymized" {
		t.Fatal("the revocation removed or changed the anonymization tombstone")
	}
	var receipts int
	var localErased bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),bool_and(local_erased) FROM sso_providers.provider_grant_revocation_receipts WHERE tenant_id=$1`, tenant).Scan(&receipts, &localErased); err != nil || receipts != 1 || !localErased {
		t.Fatal("the settled receipt was not recorded once as local removal satisfied", err)
	}
}

// A refresh of an erased grant fails closed before contacting the provider,
// and the tombstone is unchanged.
func TestNativeTokenErasureFailsRefreshClosed(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "restorable-vault-refresh")
	f := x.start.enable.f
	installTokenErasureOverGrantLifecycle(t, f, true)
	login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the real enterprise grant", err)
	}
	tenant, callback := string(x.start.config.TenantID), string(login.Completion.Binding.CommandID)
	if n, err := ssopg.EraseProviderTokenSetsForTest(f.ctx, f.pool, "user-anonymized", bytes.Repeat([]byte{0x6f}, 16), x.start.config.TenantID, "owner", "", "", ""); err != nil || n != 1 {
		t.Fatal("erase the grant", n, err)
	}
	erased := readProviderTokenRow(t, f, tenant, callback)
	spec, grant := nativeOAuth2GrantVersion(t, x, login)
	cookie, err := login.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("refresh-after-erasure"))
	if err != nil {
		t.Fatal(err)
	}
	input, err := sso.NewRefreshEnterpriseToken(grant, key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ssopg.NewProviderGrantRefreshService(x.completion, ssopg.ProviderGrantRefreshConfig{
		Session: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock.System{},
			MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{x.lookup}},
		Providers: []ssopg.ProviderGrantRefreshProvider{{OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Refresh(f.ctx, input, ssopg.ProviderGrantRefreshBrowser{Origin: x.start.config.Origin, Session: authentication.NewBearerCredential(cookie), CSRF: login.CSRF})
	if err == nil || got.Completion.Outcome == identity.CommitOutcomeCommitted || x.refreshes.Load() != 0 {
		t.Fatal("a refresh of an erased grant did not fail closed before the provider", got.Completion.Outcome, err)
	}
	if after := readProviderTokenRow(t, f, tenant, callback); after.disposition != "erased" || after.ciphertext != nil || !bytes.Equal(after.digest, erased.digest) {
		t.Fatal("a refused refresh changed the tombstone")
	}
}

// A grant erased while its refresh is in flight settles instead of retrying:
// the provider's new tokens are discarded, the receipt records an unknown
// outcome without a successor, and the tombstone is unchanged.
func TestNativeTokenErasureRacingInFlightRefreshSettles(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, nativeOAuth2RefreshErasedMode)
	f := x.start.enable.f
	installTokenErasureOverGrantLifecycle(t, f, true)
	login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the real enterprise grant", err)
	}
	tenant, callback := string(x.start.config.TenantID), string(login.Completion.Binding.CommandID)
	before := readProviderTokenRow(t, f, tenant, callback)
	spec, grant := nativeOAuth2GrantVersion(t, x, login)
	cookie, err := login.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("refresh-racing-erasure"))
	if err != nil {
		t.Fatal(err)
	}
	input, err := sso.NewRefreshEnterpriseToken(grant, key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ssopg.NewProviderGrantRefreshService(x.completion, ssopg.ProviderGrantRefreshConfig{
		Session: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock.System{},
			MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{x.lookup}},
		Providers: []ssopg.ProviderGrantRefreshProvider{{OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Refresh(f.ctx, input, ssopg.ProviderGrantRefreshBrowser{Origin: x.start.config.Origin, Session: authentication.NewBearerCredential(cookie), CSRF: login.CSRF})
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || string(got.ProviderOutcome) != "unknown" || x.refreshes.Load() != 1 {
		t.Fatal("an in-flight refresh did not settle over the erased grant", got.ProviderOutcome, err)
	}
	after := readProviderTokenRow(t, f, tenant, callback)
	if after.disposition != "erased" || after.ciphertext != nil || !bytes.Equal(after.digest, before.digest) {
		t.Fatal("the refresh restored or changed the erased tombstone")
	}
	var receipts int
	var successor *string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),max(successor_version::text) FROM sso_providers.provider_grant_refresh_receipts WHERE tenant_id=$1`, tenant).Scan(&receipts, &successor); err != nil || receipts != 1 || successor != nil {
		t.Fatal("the settled refresh receipt was not recorded once without a successor", err)
	}
}
