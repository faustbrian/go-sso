//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type expiredSAMLLogoutRequestRetirer interface {
	RetireExpiredSAMLLogoutRequest(context.Context, *ssopg.ProviderSAMLLogoutRedirectService, sso.ProviderID, organization.CascadeID, identity.CommandID) error
}

// An unsettled outbound request of a deleted provider can never settle,
// since the response writer needs an enabled provider. Once expired on the
// database clock it is retired; before expiry, under a hold, or once settled
// it is refused.
func TestNativeProviderDeletionRetiresExpiredUnsettledSAMLLogoutRequest(t *testing.T) {
	for _, mode := range []string{"expired", "unexpired", "expired-current-hold", "settled"} {
		t.Run(mode, func(t *testing.T) {
			// The expiring modes, settled included, issue a two-second request;
			// unexpired keeps the production window so it cannot expire during
			// the row.
			life := 2 * time.Second
			if mode == "unexpired" {
				life = 0
			}
			x := newNativeSAMLRequestRetirementFixtureWithLife(t, 0, life)
			f, profile := x.callback.start.start.enable.f, x.callback.start.profiles[0]
			ctx := f.ctx
			start := x.started.Completion.Binding.CommandID
			tenant := string(x.record.TenantID)
			if mode == "settled" {
				if settled, err := x.service.SettleResponse(ctx, x.response); err != nil || settled.Outcome != ssopg.SAMLLogoutResponseProviderFailure {
					t.Fatal("settle the outbound request before deletion", err)
				}
			}
			installNativeProviderDeletionHistory(t, f, false)
			admin := nativeProviderDeletionService(t, x.callback.start.start.enable.base, false)
			deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
			if err != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("delete the provider with its outbound request", err)
			}
			cascade := deleted.Cascade.CascadeID
			if mode == "expired" {
				// Readiness refuses composed request custody without its
				// retirement migration, and a declaration that leaves out an
				// installed table.
				custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(ctx, f.pool)
				if err != nil {
					t.Fatal(err)
				}
				selected, err := admin.WithProviderDeletionSSOCustody(custody)
				if err != nil {
					t.Fatal(err)
				}
				if err := selected.CheckProviderDeletionSSOCustodyReadiness(ctx); !errors.Is(err, sso.ErrUnavailable) {
					t.Fatal("readiness accepted request custody without its retirement column", err)
				}
				if _, err := admin.WithProviderDeletionSSOCustody(ssopg.ProviderDeletionSSOCustody{SAMLLogoutResponses: true}); !errors.Is(err, sso.ErrInvalidInput) {
					t.Fatal("responses were composed without requests", err)
				}
			}
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 830, ValidationVersion: 831})
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 832, ValidationVersion: 833})
			installSSOSubjectRetirementBasis(t, f, "organization_sessions", 834)
			if mode == "expired" {
				// With both retirement migrations in place, leaving out the
				// installed subject table is the only mismatch.
				custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(ctx, f.pool)
				if err != nil || !custody.SAMLLogoutSubjects {
					t.Fatal("the fixture must install logout subjects", err)
				}
				custody.SAMLLogoutSubjects = false
				selected, err := admin.WithProviderDeletionSSOCustody(custody)
				if err != nil {
					t.Fatal(err)
				}
				if err := selected.CheckProviderDeletionSSOCustodyReadiness(ctx); !errors.Is(err, sso.ErrUnavailable) {
					t.Fatal("readiness accepted an undeclared installed subject table", err)
				}
			}
			var remaining time.Duration
			if err := f.pool.Raw().QueryRow(ctx, `SELECT r.expires_at-clock_timestamp() FROM sso_providers.saml_logout_requests r
 WHERE r.tenant_id=$1 AND r.request_id=$2`, tenant, "_"+string(start)).Scan(&remaining); err != nil {
				t.Fatal(err)
			}
			if mode == "unexpired" && remaining < time.Minute {
				t.Fatal("the unexpired request would expire during the row", remaining)
			}
			if mode != "unexpired" {
				// Wait out the shortened window on the database clock.
				if _, err := f.pool.Raw().Exec(ctx, `SELECT pg_sleep(greatest(0,extract(epoch FROM $1::interval))+0.2)`, remaining); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "expired-current-hold" {
				if _, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=deletion_legal_hold_version+1
 WHERE tenant_id=$1 AND provider_id=$2`, tenant, profile.ProviderID); err != nil {
					t.Fatal(err)
				}
			}
			retirer := any(withFixtureSSOCustody(t, admin, f.pool)).(expiredSAMLLogoutRequestRetirer)
			retire := func() error {
				return retirer.RetireExpiredSAMLLogoutRequest(ctx, x.service, profile.ProviderID, cascade, start)
			}
			if mode != "expired" {
				if err := retire(); !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("an unexpired, held or settled-and-expired request was retired as expired", err)
				}
				assertSSODrain(t, f.pool, tenant, string(profile.OrganizationID), string(profile.ProviderID), string(cascade), "saml-logout-request", true)
				return
			}
			if err := any(admin).(settledSAMLLogoutRequestRetirer).RetireSettledSAMLLogoutRequest(ctx, x.service, profile.ProviderID, cascade, start); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("an unsettled request was retired as settled", err)
			}
			assertSSODrain(t, f.pool, tenant, string(profile.OrganizationID), string(profile.ProviderID), string(cascade), "saml-logout-request", true)
			for attempt := range 2 {
				if err := retire(); err != nil {
					t.Fatal("retire and repeat the expired unsettled request", attempt, err)
				}
			}
			var retired, audited bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT r.request_envelope IS NULL AND r.retired_at IS NOT NULL AND r.retirement_cascade_id=$3
 AND NOT EXISTS(SELECT 1 FROM sso_providers.saml_logout_responses s WHERE s.tenant_id=r.tenant_id AND s.request_id=r.request_id),
 (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.saml-logout-request.retire-expired' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.saml_logout_request.retired.v1')
 FROM sso_providers.saml_logout_requests r WHERE r.tenant_id=$1 AND r.request_id=$2`,
				tenant, "_"+string(start), nativeSAMLRetirementIDBytes(t, string(cascade))).Scan(&retired, &audited); err != nil || !retired || !audited {
				t.Fatal("the expired request was not erased, audited and published once", err)
			}
			assertSSODrain(t, f.pool, tenant, string(profile.OrganizationID), string(profile.ProviderID), string(cascade), "saml-logout-request", false)
			x.assertRevoked()
		})
	}
}

// An expired, never-answered RelayState request is retired only through the
// RelayState-selected composition; its one-use capability expired with it.
func TestNativeProviderDeletionRetiresExpiredSAMLLogoutRelayState(t *testing.T) {
	assertNativeSAMLLogoutRelayStateWithLife(t, 2*time.Second, false, nil, func(x *nativeSAMLCallbackFixture, withoutRelay, relay *ssopg.ProviderSAMLLogoutRedirectService, start identity.CommandID) {
		f, profile := x.start.start.enable.f, x.start.profiles[0]
		ctx := f.ctx
		tenant := string(x.start.start.config.TenantID)
		installNativeProviderDeletionHistory(t, f, false)
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 826, ValidationVersion: 827})
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 828, ValidationVersion: 829})
		installSSOSubjectRetirementBasis(t, f, "organization_sessions", 830)
		admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
		deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
		if err != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("delete the provider with its RelayState request", err)
		}
		raw := nativeSAMLRetirementIDBytes(t, string(start))
		if _, err := f.pool.Raw().Exec(ctx, `SELECT pg_sleep(greatest(0,extract(epoch FROM (SELECT expires_at-clock_timestamp()
 FROM sso_providers.saml_logout_requests WHERE tenant_id=$1 AND start_command_id=$2)))+0.2)`, tenant, raw); err != nil {
			t.Fatal(err)
		}
		if err := withFixtureSSOCustody(t, admin, f.pool).RetireExpiredSAMLLogoutRequest(ctx, withoutRelay, profile.ProviderID, deleted.Cascade.CascadeID, start); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("a composition without RelayState retired a RelayState request", err)
		}
		if err := withFixtureSSOCustody(t, admin, f.pool).RetireExpiredSAMLLogoutRequest(ctx, relay, profile.ProviderID, deleted.Cascade.CascadeID, start); err != nil {
			t.Fatal("retire the expired RelayState request", err)
		}
		var erased bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT r.request_envelope IS NULL AND r.retired_at IS NOT NULL
 AND (SELECT count(*)=1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.purpose='identity.sso.saml-logout-relay-settle'
  AND g.uses=0 AND g.expires_at<=r.expires_at AND g.expires_at<clock_timestamp())
 FROM sso_providers.saml_logout_requests r WHERE r.tenant_id=$1 AND r.start_command_id=$2`, tenant, raw).Scan(&erased); err != nil || !erased {
			t.Fatal("the expired RelayState request was not erased, or its capability was still live", err)
		}
	})
}
