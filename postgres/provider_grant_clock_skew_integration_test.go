//go:build integration

package postgres_test

import (
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// nativeGrantLeadingClock is the application clock of the grant skew tests.
// It leads the database by far more than the few milliseconds between the
// router stamping a command's start and Work reading database time, so a start
// judged on database time is never reached.
var nativeGrantLeadingClock = nativeSAMLLogoutOffsetClock{offset: 500 * time.Millisecond}

// nativeGrantLeadingClockFixture is an enterprise OAuth2 session and grant
// issued on the system clock, and a login completion whose router runs on
// nativeGrantLeadingClock.
type nativeGrantLeadingClockFixture struct {
	x          nativeOAuth2JourneyFixture
	grant      sso.TokenVersion
	audience   string
	completion *ssopg.ProviderOAuth2LoginCompletionService
	cookie     []byte
	csrf       session.CSRFToken
}

func newNativeGrantLeadingClockFixture(t *testing.T, mode string, refreshErasure bool, sources []migrations.Source) nativeGrantLeadingClockFixture {
	t.Helper()
	x := newNativeOAuth2JourneyFixture(t, mode)
	f := x.start.enable.f
	if refreshErasure {
		erasure, err := (kernel.SSOEnterpriseGrantRefreshPreparationErasureMigrationSource{Base: f.history, Version: 355}).Load(f.ctx)
		if err != nil || len(erasure) != len(f.history)+1 {
			t.Fatal("load refresh erasure after the actual callback history", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, erasure[len(erasure)-1].UpSQL()); err != nil {
			t.Fatal("install refresh erasure", err)
		}
	}
	for _, source := range sources {
		steps, err := source.Load(f.ctx)
		if err != nil || len(steps) == 0 {
			t.Fatal("load grant lifecycle migration", err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install grant lifecycle migration", err)
			}
		}
	}
	login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the real enterprise session and grant", err)
	}
	spec, err := login.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := login.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := sso.NewTokenVersion(sso.TokenVersionSpec{
		TenantID: spec.TenantID, OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID,
		ProviderSubject: nativeOAuth2JourneySubject, CommandID: login.Completion.Binding.CommandID,
		CredentialGeneration: x.start.profile.CredentialGeneration, Version: 1, Purpose: sso.EnterpriseTokenPurpose,
	})
	if err != nil {
		t.Fatal(err)
	}
	router, err := newProviderRouterWithClock(t, x.start.enable, nativeGrantLeadingClock).WithProtocolRegistry()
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
	// Without a trailing database the regression cannot be reached, so a
	// passing run would prove nothing.
	var trails bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp() + interval '250 milliseconds' < $1`, nativeGrantLeadingClock.Now()).Scan(&trails); err != nil || !trails {
		t.Fatal("the database clock does not trail the leading application clock", err)
	}
	return nativeGrantLeadingClockFixture{x: x, grant: grant, audience: spec.Audience, completion: completion, cookie: cookie, csrf: login.CSRF}
}

// sessionConfig leaves Clock unset: the grant services always replace it with
// the router's clock.
func (l nativeGrantLeadingClockFixture) sessionConfig() session.ServiceConfig {
	return session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: l.audience,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{l.x.lookup}}
}

func nativeGrantIdempotencyKey(t *testing.T, name string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(name))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestNativeEnterpriseOAuth2RevokeAdmitsWhenDatabaseClockTrails revokes on an
// application clock that leads the database. The command's start is stamped on
// that clock, so admission inside Work must not judge it on database time.
func TestNativeEnterpriseOAuth2RevokeAdmitsWhenDatabaseClockTrails(t *testing.T) {
	l := newNativeGrantLeadingClockFixture(t, "restorable-vault-revoke-local-outcome", false, []migrations.Source{
		ssopg.ProviderGrantFenceMigrationSource{Version: 355},
		ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 356},
	})
	x := l.x
	svc, err := ssopg.NewProviderGrantRevocationService(l.completion, ssopg.ProviderGrantRevocationConfig{
		Session: l.sessionConfig(),
		Endpoints: []ssopg.ProviderGrantRevocationEndpoint{{
			OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID, URL: "https://provider.example.com/revoke",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	input, err := sso.NewRevokeEnterpriseToken(l.grant, nativeGrantIdempotencyKey(t, "leading-application-clock-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderGrantRevocationBrowser{Origin: x.start.config.Origin,
		Session: authentication.NewBearerCredential(l.cookie), CSRF: l.csrf}
	got, err := svc.Revoke(x.start.enable.f.ctx, input, browser)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || !got.LocalErased || x.revokes.Load() != 1 {
		t.Fatalf("a database clock trailing the application clock refused the revocation: erased=%t sends=%d err=%v",
			got.LocalErased, x.revokes.Load(), err)
	}
}

// TestNativeEnterpriseOAuth2RefreshAdmitsWhenDatabaseClockTrails is the
// refresh counterpart of the revocation skew test.
func TestNativeEnterpriseOAuth2RefreshAdmitsWhenDatabaseClockTrails(t *testing.T) {
	l := newNativeGrantLeadingClockFixture(t, "restorable-vault-refresh", true, []migrations.Source{
		ssopg.ProviderGrantFenceMigrationSource{Version: 356},
		ssopg.ProviderGrantRefreshMigrationSource{Version: 357, ValidationVersion: 358, ReceiptVersion: 359},
		ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 360},
	})
	x := l.x
	svc, err := ssopg.NewProviderGrantRefreshService(l.completion, ssopg.ProviderGrantRefreshConfig{
		Session:   l.sessionConfig(),
		Providers: []ssopg.ProviderGrantRefreshProvider{{OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	input, err := sso.NewRefreshEnterpriseToken(l.grant, nativeGrantIdempotencyKey(t, "leading-application-clock-refresh"))
	if err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderGrantRefreshBrowser{Origin: x.start.config.Origin,
		Session: authentication.NewBearerCredential(l.cookie), CSRF: l.csrf}
	got, err := svc.Refresh(x.start.enable.f.ctx, input, browser)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || string(got.ProviderOutcome) != "rotated" || x.refreshes.Load() != 1 {
		t.Fatalf("a database clock trailing the application clock refused the refresh: outcome=%s sends=%d err=%v",
			got.ProviderOutcome, x.refreshes.Load(), err)
	}
}
