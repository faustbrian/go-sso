//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// onApplicationClock runs config on app, with the organization repository a
// deployment composes on the same clock.
func onApplicationClock(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, app appClockTrailing) ssopg.ProviderServiceConfig {
	t.Helper()
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: app})
	if err != nil {
		t.Fatal(err)
	}
	config.Clock, config.Sessions, config.Organizations = app, trailingClockSessions(t, f, app), repository
	return config
}

// TestNativeProviderDisableAdmitsWhenDatabaseClockLeads disables on an
// application clock 80ms behind the database. Admission validates the
// organization observation on that clock, so the disable service must observe
// it there too; observed on the system clock, it was verified in the
// application clock's future and refused.
func TestNativeProviderDisableAdmitsWhenDatabaseClockLeads(t *testing.T) {
	x := newProviderLoginStartFixture(t)
	f := x.enable.f
	app := appClockTrailing{lag: 80 * time.Millisecond}
	requireDatabaseClockSide(t, f, app, false)
	service, err := ssopg.NewProviderService(f.pool, onApplicationClock(t, f, x.enable.config, app),
		f.auth(string(x.enable.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if service, err = service.ForOrganization(string(x.enable.proof.OrganizationID)); err != nil {
		t.Fatal(err)
	}
	if service, err = service.WithProviderDisableAuthorization(providerDisablePolicy{}); err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderDisable(f.ctx, nativeProviderDisableRequest(t, x, sso.ActiveTransactionRevoke))
	if err != nil || !out.Disabled || out.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a database clock 80ms ahead of the application clock refused provider disablement", err)
	}
}

// TestNativeProviderBrowserReadAdmitsWhenDatabaseClockLeads reads a provider
// through the browser read service on an application clock 80ms behind the
// database, for the same reason as the disable case.
func TestNativeProviderBrowserReadAdmitsWhenDatabaseClockLeads(t *testing.T) {
	const tenant = "org-test-basic"
	f, legacy, config := newProviderFixtureForTenant(t, tenant, true,
		sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installProviderBrowserReadHistory(t, f)
	legacy = withProviderEnforcement(t, legacy)
	registration := providerRequest(t, "https://browser-clock.example.com", "browser-clock-oidc")
	created, err := legacy.ProviderRegisterOidc(f.ctx, registration)
	if err != nil || created.Provider.ID == "" {
		t.Fatal("seed a provider to read", err)
	}
	setProviderBrowserReadCookie(t, f)
	app := appClockTrailing{lag: 80 * time.Millisecond}
	requireDatabaseClockSide(t, f, app, false)
	service, err := ssopg.NewProviderBrowserReadService(f.pool, onApplicationClock(t, f, config, app), ssopg.ProviderBrowserReadConfig{
		TenantID: tenant, Cookie: f.auth(tenant, "owner").Bearer, Network: "127.0.0.1", OrganizationID: registration.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.ProviderGet(f.ctx, sso.ProviderID(created.Provider.ID))
	if err != nil || got.Provider.ID != created.Provider.ID {
		t.Fatal("a database clock 80ms ahead of the application clock refused the browser read", err)
	}
}
