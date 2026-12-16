//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// appClockAhead is the application clock of a deployment whose database clock
// trails it, as a container or VM clock commonly does by a few milliseconds.
type appClockAhead struct{ lag time.Duration }

func (c appClockAhead) Now() time.Time { return time.Now().Add(c.lag) }

// trailingClockSessions validates the fixture's sessions on the application
// clock app, ahead of the database clock.
func trailingClockSessions(t *testing.T, f *orgFixture, app appClockAhead) *session.SessionService {
	t.Helper()
	sessions, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{
		Repository: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second}, Profile: f.profile,
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: f.profile.Audience, Clock: app,
			MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{f.key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

func TestNativeProviderAdmissionToleratesTrailingDatabaseClock(t *testing.T) {
	f, _, config := newProviderFixtureForTenant(t, "org-test-basic", false)
	app := appClockAhead{lag: 100 * time.Millisecond}
	config.Clock, config.Sessions = app, trailingClockSessions(t, f, app)
	service, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	registration := providerRequest(t, "https://trailing-clock.example.com", "trailing-database-clock")
	registered, err := withProviderUpdateOwner(t, service).ProviderRegisterOidc(f.ctx, registration)
	if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 {
		t.Fatal("a database clock trailing the application clock denied an accepted session", err)
	}
}

func TestNativeProviderCredentialsRotateToleratesTrailingDatabaseClock(t *testing.T) {
	f, _, config := newProviderFixture(t)
	app := appClockAhead{lag: 500 * time.Millisecond}
	config.Clock, config.Sessions = app, trailingClockSessions(t, f, app)
	service, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	base := withProviderUpdateOwner(t, service)
	registration := providerRequest(t, "https://trailing-credentials.example.com", "trailing-credential-registration")
	created, err := base.ProviderRegisterOidc(f.ctx, registration)
	if err != nil {
		t.Fatal("register under a trailing database clock", err)
	}
	installProviderCredentials(t, f)
	base, err = base.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	out, err := nativeCredentialService(t, base).ProviderCredentialsRotate(f.ctx, nativeCredentialRequest(t, f, config, created.Provider.ID, 1, 1))
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || !out.Active {
		t.Fatal("a database clock trailing the application clock denied credential rotation in Work", err)
	}
}
