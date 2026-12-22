//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// appClockAhead is the application clock of a deployment whose database clock
// trails it, as a container or VM clock commonly does by a few milliseconds.
type appClockAhead struct{ lag time.Duration }

func (c appClockAhead) Now() time.Time { return time.Now().Add(c.lag) }

// appClockTrailing is the application clock of a deployment whose database
// clock runs lag ahead of it.
type appClockTrailing struct{ lag time.Duration }

func (c appClockTrailing) Now() time.Time { return time.Now().Add(-c.lag) }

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

func TestNativeEnforcementEvidenceToleratesTrailingDatabaseClock(t *testing.T) {
	f, _, _ := newProviderFixtureForTenant(t, "org-test-basic", false)
	app := appClockAhead{lag: 100 * time.Millisecond}
	sessions := trailingClockSessions(t, f, app)
	auth := f.auth("org-test-basic", "owner")
	token, err := session.ParseToken(auth.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(f.ctx, session.GetRequest{TenantID: auth.TenantID, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("observe the seeded owner session", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	member, err := repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: auth.TenantID, OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ActorID: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	evaluated := app.Now()
	var databaseNow time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	if !databaseNow.Before(evaluated) {
		t.Fatal("the fixture's database clock does not trail the application clock")
	}
	evidence := ssopg.EnforcementEvidenceForTest{Clock: app, Session: read, Member: member, Evaluated: evaluated, Deadline: evaluated.Add(20 * time.Second)}
	if !evidence.ValidAtDatabaseForTest(databaseNow) {
		t.Fatal("a database clock trailing the application clock invalidated enforcement evidence")
	}
	issuedAt := evaluated // the latest IssuedAt the admission can stamp
	if !evidence.BreakGlassIssueTimelyForTest(issuedAt, databaseNow) {
		t.Fatal("a database clock trailing the application clock invalidated a break-glass issue intent")
	}
	route := sso.DomainRouteBinding{ObservedAt: evaluated, ValidUntil: evaluated.Add(20 * time.Second)}
	if !evidence.EnforcementActivationTimelyForTest(app, route, databaseNow) {
		t.Fatal("a database clock trailing the application clock invalidated an enforcement activation route")
	}

	// The application clock is still before the deadline here, so only the
	// database-time bound can refuse this.
	if !app.Now().Before(evidence.Deadline) || evidence.ValidAtDatabaseForTest(evidence.Deadline) {
		t.Fatal("database time at the evidence deadline was accepted")
	}
	expired := evidence
	expired.Deadline = databaseNow
	if expired.ValidAtDatabaseForTest(databaseNow) || expired.BreakGlassIssueTimelyForTest(issuedAt, databaseNow) {
		t.Fatal("database time past the evidence deadline was accepted")
	}
	if evidence.BreakGlassIssueTimelyForTest(app.Now().Add(time.Hour), databaseNow) {
		t.Fatal("a break-glass intent issued after the application clock was accepted")
	}
	future := route
	future.ObservedAt = app.Now().Add(time.Hour)
	if evidence.EnforcementActivationTimelyForTest(app, future, databaseNow) {
		t.Fatal("a route observed after the application clock was accepted")
	}
	stale := route
	stale.ValidUntil = databaseNow
	if evidence.EnforcementActivationTimelyForTest(app, stale, databaseNow) {
		t.Fatal("database time past the route deadline was accepted")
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

func TestNativeProviderEnableToleratesTrailingDatabaseClock(t *testing.T) {
	app := appClockAhead{lag: 100 * time.Millisecond}
	x := newProviderEnableFixtureWith(t, "org-test-basic", func(f *orgFixture, config *ssopg.ProviderServiceConfig) {
		config.Clock, config.Sessions = app, trailingClockSessions(t, f, app)
	})
	binding, err := x.request.CredentialCheckpoint.Bindings()
	if err != nil || binding.ExpiresAt.Sub(binding.ObservedAt) > 20*time.Second {
		t.Fatal("the credential checkpoint exceeds its observation span", err)
	}
	enabled, err := x.service.ProviderEnable(x.f.ctx, x.request)
	if err != nil || !enabled.Provider.Enabled {
		t.Fatal("a database clock trailing the application clock denied provider enablement", err)
	}
}

func TestNativeProviderCredentialsRotateAcceptsAppStampedReference(t *testing.T) {
	f, _, config := newProviderFixture(t)
	app := appClockAhead{lag: 500 * time.Millisecond}
	config.Clock, config.Sessions = app, trailingClockSessions(t, f, app)
	service, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	base := withProviderUpdateOwner(t, service)
	registration := providerRequest(t, "https://app-stamped-reference.example.com", "app-stamped-reference-registration")
	created, err := base.ProviderRegisterOidc(f.ctx, registration)
	if err != nil {
		t.Fatal("register under a trailing database clock", err)
	}
	installProviderCredentials(t, f)
	base, err = base.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	// The caller stamps the reference on its application clock, ahead of the
	// database clock.
	request := nativeCredentialRequestIssuedAt(t, f, "org-test-basic", config, created.Provider.ID, 1, 1, app.Now())
	out, err := nativeCredentialService(t, base).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || !out.Active {
		t.Fatal("a database clock trailing the application clock refused an application-stamped credential reference", err)
	}
	future := nativeCredentialRequestIssuedAt(t, f, "org-test-basic", config, created.Provider.ID, 2, 2, app.Now().Add(time.Hour))
	if _, err := nativeCredentialService(t, base).ProviderCredentialsRotate(f.ctx, future); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a credential reference issued after the application clock was accepted", err)
	}
}
