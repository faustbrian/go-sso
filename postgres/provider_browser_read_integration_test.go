//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type providerBrowserReadPolicyFunc func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (f providerBrowserReadPolicyFunc) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	return f(ctx, dc)
}

func TestNativeProviderBrowserReadInventory(t *testing.T) {
	const tenant = "org-test-basic"
	f, legacy, config := newProviderFixtureForTenant(t, tenant, true,
		sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installProviderBrowserReadHistory(t, f)
	legacy = withProviderEnforcement(t, legacy)
	registration := providerRequest(t, "https://browser-inventory.example.com", "browser-inventory-oidc")
	oidc, err := legacy.ProviderRegisterOidc(f.ctx, registration)
	if err != nil || oidc.Provider.ID == "" {
		t.Fatal("seed native OIDC provider before cookie selection", err)
	}
	oauthService, err := legacy.WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	oauth, err := oauthService.ProviderRegisterOauth(f.ctx, providerOAuthRegistrationRequest(t, registration.OrganizationID))
	if err != nil || oauth.Provider.ID == "" {
		t.Fatal("seed native OAuth2 provider before cookie selection", err)
	}
	var want []sso.Provider
	for _, registered := range []sso.Provider{oidc.Provider, oauth.Provider} {
		observed, err := oauthService.ProviderGet(f.ctx, sso.ProviderGetRequest{
			OrganizationID: registration.OrganizationID, ProviderID: sso.ProviderID(registered.ID),
		})
		if err != nil || observed.Provider.ID != registered.ID || observed.Provider.EnforcementVersion != 1 {
			t.Fatal("native metadata owner did not observe the legitimately registered enforcement policy", err)
		}
		want = append(want, observed.Provider)
	}
	slices.SortFunc(want, func(a, b sso.Provider) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	setProviderBrowserReadCookie(t, f)
	browser := ssopg.ProviderBrowserReadConfig{TenantID: tenant, Cookie: f.auth(tenant, "owner").Bearer,
		Network: "127.0.0.1", OrganizationID: registration.OrganizationID}
	selectRead := func(c ssopg.ProviderServiceConfig, b ssopg.ProviderBrowserReadConfig) *ssopg.ProviderBrowserReadService {
		t.Helper()
		service, err := ssopg.NewProviderBrowserReadService(f.pool, c, b)
		if err != nil {
			t.Fatal("select native read-only browser service", err)
		}
		return service
	}
	var decisions int
	config.Authorization = providerBrowserReadPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		decisions++
		if dc.Request.Action != "org:sso-read" || dc.Request.Tenant != tenant || dc.Request.Subject.ID != "owner" ||
			dc.Request.Resource.Type != "organization" || string(dc.Request.Resource.ID) != browser.OrganizationID {
			return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
		}
		return (fixturePolicy{}).Decide(ctx, dc)
	})
	service := selectRead(config, browser)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET configuration_envelope=$1 WHERE tenant_id=$2`, []byte{1}, tenant); err != nil {
		t.Fatal("make fixture envelopes unreadable without changing safe metadata", err)
	}
	for _, expected := range want {
		got, err := service.ProviderGet(f.ctx, sso.ProviderID(expected.ID))
		if err != nil || !reflect.DeepEqual(got.Provider, expected) {
			t.Fatal("cookie Get did not preserve the exact safe native protocol projection", err)
		}
	}
	first, err := service.ProviderList(f.ctx, ssopg.ProviderBrowserReadListRequest{Limit: 1})
	if err != nil || !reflect.DeepEqual(first.Providers, want[:1]) || first.NextCursor != sso.ProviderID(want[0].ID) {
		t.Fatal("first cookie page lost stable ordering or exact native cursor", err)
	}
	second, err := service.ProviderList(f.ctx, ssopg.ProviderBrowserReadListRequest{Cursor: first.NextCursor, Limit: 1})
	if err != nil || !reflect.DeepEqual(second.Providers, want[1:]) || second.NextCursor != "" {
		t.Fatal("cookie continuation lost the native final page", err)
	}
	if decisions == 0 {
		t.Fatal("safe browser inventory bypassed the native policy owner")
	}
	if out, err := legacy.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: browser.OrganizationID, ProviderID: sso.ProviderID(want[0].ID)}); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("explicit bearer service accepted original cookie custody", err)
	}
	for _, provider := range []sso.ProviderID{"missing-provider", sso.ProviderID(want[0].ID)} {
		foreign := browser
		foreign.TenantID = "org-test-other"
		if out, err := selectRead(config, foreign).ProviderGet(f.ctx, provider); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
			t.Fatal("cookie provider read crossed its configured tenant", err)
		}
	}
	foreign := browser
	foreign.OrganizationID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	if out, err := selectRead(config, foreign).ProviderList(f.ctx, ssopg.ProviderBrowserReadListRequest{Limit: 1}); !errors.Is(err, sso.ErrForbidden) || len(out.Providers) != 0 {
		t.Fatal("cookie inventory crossed its configured organization", err)
	}
	if out, err := service.ProviderGet(f.ctx, "missing-provider"); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("missing provider exposed a different denial or metadata", err)
	}
	deniedConfig := config
	deniedConfig.Authorization = providerBrowserReadPolicyFunc(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
	})
	denied := selectRead(deniedConfig, browser)
	if out, err := denied.ProviderGet(f.ctx, sso.ProviderID(want[0].ID)); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("current native policy denial returned provider metadata", err)
	}
	if out, err := denied.ProviderList(f.ctx, ssopg.ProviderBrowserReadListRequest{Limit: 1}); !errors.Is(err, sso.ErrForbidden) || len(out.Providers) != 0 {
		t.Fatal("current native policy denial returned inventory", err)
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if out, err := service.ProviderGet(canceled, sso.ProviderID(want[0].ID)); !errors.Is(err, context.Canceled) || out.Provider.ID != "" {
		t.Fatal("canceled native read returned metadata", err)
	}
	if out, err := service.ProviderList(canceled, ssopg.ProviderBrowserReadListRequest{Limit: 1}); !errors.Is(err, context.Canceled) || len(out.Providers) != 0 {
		t.Fatal("canceled native read returned inventory", err)
	}
	deadline, stop := context.WithDeadline(f.ctx, time.Now().Add(-time.Second))
	defer stop()
	if out, err := service.ProviderGet(deadline, sso.ProviderID(want[0].ID)); !errors.Is(err, context.DeadlineExceeded) || out.Provider.ID != "" {
		t.Fatal("earlier caller deadline returned metadata", err)
	}
	revokingConfig := config
	revokingConfig.Authorization = providerBrowserReadPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id='session-owner'`, tenant); err != nil {
			return authorization.Decision{}, err
		}
		return (fixturePolicy{}).Decide(ctx, dc)
	})
	if out, err := selectRead(revokingConfig, browser).ProviderGet(f.ctx, sso.ProviderID(want[0].ID)); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("metadata escaped after original cookie was revoked during the read", err)
	}
	if out, err := service.ProviderList(f.ctx, ssopg.ProviderBrowserReadListRequest{Cursor: first.NextCursor, Limit: 1}); !errors.Is(err, sso.ErrForbidden) || len(out.Providers) != 0 {
		t.Fatal("continuation reused revoked cookie authority", err)
	}
	var providers, effects, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM sso_providers.providers),
 (SELECT count(*) FROM sso_providers.command_effects),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_registered.v1')`).Scan(&providers, &effects, &events); err != nil || providers != 2 || effects != 2 || events != 2 {
		t.Fatal("read-only browser inventory changed native provider command effects", err)
	}
}

func TestNativeProviderBrowserReadRequiresPersistedEnforcement(t *testing.T) {
	f, legacy, config := newProviderFixtureForTenant(t, "org-test-basic", true,
		sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installProviderBrowserReadHistory(t, f)
	request := providerRequest(t, "https://browser-without-policy.example.com", "browser-without-policy")
	created, err := legacy.ProviderRegisterOidc(f.ctx, request)
	if err != nil || created.Provider.ID == "" {
		t.Fatal("seed legacy provider without an enforcement policy", err)
	}
	setProviderBrowserReadCookie(t, f)
	service, err := ssopg.NewProviderBrowserReadService(f.pool, config, ssopg.ProviderBrowserReadConfig{
		TenantID: "org-test-basic", OrganizationID: request.OrganizationID, Network: "127.0.0.1", Cookie: f.auth("org-test-basic", "owner").Bearer,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.ProviderGet(f.ctx, sso.ProviderID(created.Provider.ID)); !errors.Is(err, sso.ErrUnavailable) || out.Provider.ID != "" {
		t.Fatal("missing policy became usable browser provider metadata", err)
	}
	if out, err := service.ProviderList(f.ctx, ssopg.ProviderBrowserReadListRequest{Limit: 1}); !errors.Is(err, sso.ErrUnavailable) || len(out.Providers) != 0 {
		t.Fatal("missing policy became usable browser provider inventory", err)
	}
	var policies int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.enforcement_policies`).Scan(&policies); err != nil || policies != 0 {
		t.Fatal("browser read initialized an absent enforcement policy", err)
	}
}

func installProviderBrowserReadHistory(t *testing.T, f *orgFixture) {
	t.Helper()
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
	history := append(migrationList(nil), f.history...)
	for _, source := range []migrations.Source{
		ssopg.ProviderUpdateMigrationSource{Version: 321},
		ssopg.ProviderProtocolMigrationSource{Version: 322, ValidationVersion: 323},
		ssopg.ProviderEnforcementMigrationSource{Version: 327},
	} {
		more, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, more...)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("install real protocol and enforcement metadata history", err)
		}
	}
}

func setProviderBrowserReadCookie(t *testing.T, f *orgFixture) {
	t.Helper()
	key, err := session.NewCSRFKey(1, []byte("provider-inventory-fixture-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := token.Digest(key, session.CSRFBinding{TenantID: "org-test-basic", SessionID: "session-owner", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := state.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization_sessions.sessions
 SET record=record || jsonb_build_object('Schema',2,'CSRF',$1::jsonb)
 WHERE tenant_id='org-test-basic' AND session_id='session-owner'`, wire); err != nil {
		t.Fatal("select genuine digest-only browser session in native fixture", err)
	}
}
