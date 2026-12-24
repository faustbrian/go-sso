//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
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
// clock app, on either side of the database clock.
func trailingClockSessions(t *testing.T, f *orgFixture, app clock.Clock) *session.SessionService {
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

// appStampedAdmin is the enable fixture's owner signed in again just now on
// the application clock app, which stamps the password session as a real
// password sign-in does. stamp is that session's issue stamp.
type appStampedAdmin struct {
	base, bound, enable *ssopg.ProviderService
	config              ssopg.ProviderServiceConfig
	stamp               time.Time
}

// appStampedRun selects the clocks of a run. app stamps the session and runs
// the provider services; organizations stamps the base organization
// observations, which a deployment reads on the same clock as app. proofAge is
// how long before the session its password proof was issued. requireLead
// makes each step check that database time was still behind the session's
// stamp after the step, so the skew was in effect throughout it.
type appStampedRun struct {
	app, organizations clock.Clock
	proofAge           time.Duration
	requireLead        bool
	// stampAhead stamps the session this far ahead of app, as another
	// application host whose clock leads this one would.
	stampAhead time.Duration
	// beforeStep and afterStep, when set, check a condition just before and
	// just after each step acts.
	beforeStep, afterStep func(admin appStampedAdmin, step string)
}

// after runs run.afterStep for step, if any.
func (run appStampedRun) after(admin appStampedAdmin, step string) {
	if run.afterStep != nil {
		run.afterStep(admin, step)
	}
}

// before runs run.beforeStep for step, if any.
func (run appStampedRun) before(admin appStampedAdmin, step string) {
	if run.beforeStep != nil {
		run.beforeStep(admin, step)
	}
}

// databaseClock reads clock_timestamp().
func databaseClock(t *testing.T, f *orgFixture) time.Time {
	t.Helper()
	var now time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// newAppStampedAdmin issues the owner a session stamped at app's now and
// composes the provider services on app. The enable service observes the
// organization on app whatever organizations is.
func newAppStampedAdmin(t *testing.T, x providerEnableFixture, run appStampedRun, suffix string) appStampedAdmin {
	t.Helper()
	f := x.f
	config := x.config
	config.Clock, config.Sessions = run.app, trailingClockSessions(t, f, run.app)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: run.organizations})
	if err != nil {
		t.Fatal(err)
	}
	config.Organizations = repository
	stamp := run.app.Now().Add(run.stampAhead).UTC().Truncate(time.Microsecond)
	f.seedSession(t, "org-test-basic", "owner", "-"+suffix, stamp, run.proofAge)
	service, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	base := withProviderUpdateOwner(t, service)
	bound, err := base.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	enable, err := bound.WithProviderEnableAuthorization(enablePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return appStampedAdmin{base: base, bound: bound, enable: enable, config: config, stamp: stamp}
}

// requireDatabaseClockSide fails the test unless, when it is called, the
// database clock is on the expected side of app. It checks one instant only;
// appStampedRun.requireLead checks each step.
func requireDatabaseClockSide(t *testing.T, f *orgFixture, app clock.Clock, databaseTrails bool) {
	t.Helper()
	var trails bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp() < $1`, app.Now()).Scan(&trails); err != nil || trails != databaseTrails {
		t.Fatal("the database clock is on the wrong side of the application clock", databaseTrails, err)
	}
}

// requireStillAhead fails the test unless database time is still behind the
// session's stamp after step.
func requireStillAhead(t *testing.T, x providerEnableFixture, run appStampedRun, admin appStampedAdmin, step string) {
	t.Helper()
	if !run.requireLead {
		return
	}
	var behind bool
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT clock_timestamp() < $1`, admin.stamp).Scan(&behind); err != nil || !behind {
		t.Fatalf("database time caught up with the session stamp during %s: %v", step, err)
	}
}

// appStampedAdminSteps are the administrative steps an owner who signed in on
// the application clock runs. observe is the enable service's credential
// checkpoint read, which admits the session without Work; the others commit
// in Work.
var appStampedAdminSteps = []string{"register", "rotate", "observe", "enable"}

// runAppStampedAdmin runs each step for an owner who signed in on run.app just
// before it, and returns each step's error. Rotation targets the fixture's
// provider at version 2; observe and enable target the version it leaves.
func runAppStampedAdmin(t *testing.T, x providerEnableFixture, run appStampedRun, name string) map[string]error {
	t.Helper()
	f := x.f
	out := map[string]error{}
	admin := newAppStampedAdmin(t, x, run, name+"-register")
	run.before(admin, "register")
	_, out["register"] = admin.base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://app-stamped-"+name+".example.com", "app-stamped-register-"+name))
	requireStillAhead(t, x, run, admin, "register")
	run.after(admin, "register")

	admin = newAppStampedAdmin(t, x, run, name+"-rotate")
	// The caller seals the reference on its own clock.
	rotate := nativeCredentialRequestIssuedAt(t, f, "org-test-basic", admin.config, x.request.ProviderID, 2, 2, run.app.Now())
	version := x.request.ExpectedVersion
	run.before(admin, "rotate")
	rotated, err := nativeCredentialService(t, admin.bound).ProviderCredentialsRotate(f.ctx, rotate)
	if out["rotate"] = err; err == nil {
		version = rotated.Version
	}
	requireStillAhead(t, x, run, admin, "rotate")
	run.after(admin, "rotate")

	admin = newAppStampedAdmin(t, x, run, name+"-observe")
	request := x.request
	request.ExpectedVersion = version
	run.before(admin, "observe")
	checkpoint, err := admin.enable.ObserveProviderCredentialCheckpoint(f.ctx, x.request.ProviderID, version)
	if out["observe"] = err; err == nil {
		request.CredentialCheckpoint = checkpoint
	}
	requireStillAhead(t, x, run, admin, "observe")
	run.after(admin, "observe")
	// A refused attempt must not leave its key behind for a later one.
	if request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("app-stamped-enable-" + name)); err != nil {
		t.Fatal(err)
	}
	admin = newAppStampedAdmin(t, x, run, name+"-enable")
	run.before(admin, "enable")
	enabled, err := admin.enable.ProviderEnable(f.ctx, request)
	if err == nil && !enabled.Provider.Enabled {
		t.Fatal("enablement returned a disabled provider")
	}
	out["enable"] = err
	requireStillAhead(t, x, run, admin, "enable")
	run.after(admin, "enable")
	return out
}

// requireProvider reads the fixture's provider back on the original owner.
func requireProvider(t *testing.T, x providerEnableFixture, enabled bool, version uint64) {
	t.Helper()
	stored, err := x.service.ProviderGet(x.f.ctx, sso.ProviderGetRequest{OrganizationID: string(x.proof.OrganizationID), ProviderID: sso.ProviderID(x.request.ProviderID)})
	if err != nil || stored.Provider.Enabled != enabled || stored.Provider.Version != version {
		t.Fatalf("provider read back enabled=%t version=%d err=%v, want enabled=%t version=%d",
			stored.Provider.Enabled, stored.Provider.Version, err, enabled, version)
	}
}

// TestNativeProviderAdminAdmitsAppStampedSessionAcrossClocks signs the owner
// in on an application clock that leads or trails the database, then runs
// each administrative step at once. Before, the admission checks and the
// session check inside Work judged the just-issued session on database time
// and refused it while database time was still before its issue stamp. The
// four-second lead, still under identity.MaximumStampLead, keeps the stamp
// ahead of database time for every step even under load, and each step checks
// that it did; the 80ms cases are not checked, since database time may catch
// up during a step.
func TestNativeProviderAdminAdmitsAppStampedSessionAcrossClocks(t *testing.T) {
	for _, c := range []struct {
		name           string
		app            clock.Clock
		databaseTrails bool
	}{
		{name: "database-trails-80ms", app: appClockAhead{lag: 80 * time.Millisecond}, databaseTrails: true},
		{name: "database-trails-4s", app: appClockAhead{lag: 4 * time.Second}, databaseTrails: true},
		{name: "database-leads-80ms", app: appClockTrailing{lag: 80 * time.Millisecond}, databaseTrails: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newProviderEnableFixture(t)
			requireDatabaseClockSide(t, x.f, c.app, c.databaseTrails)
			got := runAppStampedAdmin(t, x, appStampedRun{app: c.app, organizations: c.app, proofAge: time.Second, requireLead: c.name == "database-trails-4s"}, c.name)
			for _, step := range appStampedAdminSteps {
				if err := got[step]; err != nil {
					t.Errorf("%s refused an app-stamped session: %v", step, err)
				}
			}
			requireProvider(t, x, true, 4)
		})
	}
}

// TestNativeProviderAdminRefusesAppStampedSessionOutsideItsBounds keeps the
// judging instant at the later of database time and the session's stamps.
// Each refusal is paired on the same fixture with a session just inside the
// bound, which the Work-free checkpoint read admits.
//   - fresh-at-database-time-stale-at-stamp: the database trails by 2s and the
//     proof is 15m+1s old at the session's stamp, so the session is still
//     fresh at database time but stale at its latest stamp. Every step that
//     requires a fresh session refuses; API registration does not.
//   - stale-at-database-time-database-leads: the database leads by 2s and the
//     proof is 15m-1s old on the application clock, so the session is fresh on
//     that clock but stale at database time. The checkpoint read refuses it.
func TestNativeProviderAdminRefusesAppStampedSessionOutsideItsBounds(t *testing.T) {
	x := newProviderEnableFixture(t)
	for _, c := range []struct {
		name                string
		app, inside         clock.Clock
		databaseTrails      bool
		proofAge, insideAge time.Duration
		steps               []string
	}{
		{name: "fresh-at-database-time-stale-at-stamp", app: appClockAhead{lag: 2 * time.Second}, inside: appClockAhead{lag: 2 * time.Second},
			databaseTrails: true, proofAge: 15*time.Minute + time.Second, insideAge: 15*time.Minute - 30*time.Second,
			steps: []string{"rotate", "observe", "enable"}},
		{name: "stale-at-database-time-database-leads", app: appClockTrailing{lag: 2 * time.Second}, inside: appClockTrailing{lag: 2 * time.Second},
			proofAge: 15*time.Minute - time.Second, insideAge: 15*time.Minute - 30*time.Second,
			steps: []string{"observe"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			requireDatabaseClockSide(t, x.f, c.app, c.databaseTrails)
			run := appStampedRun{app: c.app, organizations: c.app, proofAge: c.proofAge}
			if !c.databaseTrails {
				// The proof must already be past its freshness on database time.
				run.beforeStep = func(admin appStampedAdmin, step string) {
					if age := databaseClock(t, x.f).Sub(admin.stamp.Add(-c.proofAge)); age < 15*time.Minute {
						t.Fatalf("the proof was only %v old on database time before %s", age, step)
					}
				}
				// And still fresh on the application clock after it, so only
				// judging on database time refuses.
				run.afterStep = func(admin appStampedAdmin, step string) {
					if age := c.app.Now().Sub(admin.stamp.Add(-c.proofAge)); age >= 15*time.Minute {
						t.Fatalf("the proof was %v old on the application clock after %s", age, step)
					}
				}
			}
			got := runAppStampedAdmin(t, x, run, c.name)
			for _, step := range c.steps {
				// Keep errors.Is(ErrForbidden): judging :78 on a.started returns
				// ErrInvalidInput instead, and only this assertion catches it.
				if !errors.Is(got[step], sso.ErrForbidden) {
					t.Errorf("%s admitted a session outside its bounds: %v", step, got[step])
				}
			}
			control := newAppStampedAdmin(t, x, appStampedRun{app: c.inside, organizations: c.inside, proofAge: c.insideAge}, c.name+"-inside")
			if _, err := control.enable.ObserveProviderCredentialCheckpoint(x.f.ctx, x.request.ProviderID, x.request.ExpectedVersion); err != nil {
				t.Errorf("a session just inside the bound was refused: %v", err)
			}
		})
	}
	// The refusals changed nothing: the provider is still disabled at the
	// version the fixture left.
	requireProvider(t, x, false, 2)
}

// TestNativeEnforcementAdmissionObservesOrganizationOnItsSessionClock composes
// enforcement administrator admission on a session validation clock 3s ahead
// of and 3s behind the system clock, inside go-organization's stamp lead.
// Admission validates the organization observation on that clock, so the
// observation must be stamped on it too; on the system clock, a trailing
// session clock saw an observation verified in its future.
func TestNativeEnforcementAdmissionObservesOrganizationOnItsSessionClock(t *testing.T) {
	f, _, _ := newProviderFixtureForTenant(t, "org-test-basic", false)
	key, err := session.NewCSRFKey(1, []byte("enforcement-clock-fixture-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	query := organization.CredentialAuthorityQuery{TenantID: "org-test-basic", OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ActorID: "owner"}
	for _, c := range []struct {
		name string
		app  clock.Clock
		lag  time.Duration
	}{
		{name: "session-clock-ahead", app: appClockAhead{lag: 3 * time.Second}, lag: 3 * time.Second},
		{name: "session-clock-behind", app: appClockTrailing{lag: 3 * time.Second}, lag: -3 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			config := ssopg.EnforcementAdminAdmissionConfig{
				Session: sessionpg.SessionServiceConfig{
					Repository: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second}, Profile: f.profile,
					Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: f.profile.Audience, Clock: c.app,
						MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{f.key}},
				},
				PolicyVersion: 1, MaximumDuration: 4 * time.Second, MaximumTOTPAge: time.Minute, CSRFKeys: []session.CSRFKey{key},
			}
			system := time.Now()
			observed, err := ssopg.ObserveEnforcementOrganizationForTest(f.ctx, f.pool, config, query)
			if err != nil {
				t.Fatal("observe the organization through enforcement admission", err)
			}
			// Half the lag separates the clocks well beyond the time the read
			// takes.
			if offset := observed.VerifiedAt.Sub(system); c.lag > 0 && offset < c.lag/2 || c.lag < 0 && offset > c.lag/2 {
				t.Fatalf("the observation was verified %v from the system clock, want about %v", offset, c.lag)
			}
			if err := observed.Validate(query, c.app.Now()); err != nil {
				t.Fatal("admission's own clock refused the observation", err)
			}
		})
	}
}

// TestNativeProviderAdminRefusesSessionStampedBeyondTheLead runs the provider
// services on an application clock 3s ahead of the database, inside
// identity.MaximumStampLead, so every organization observation and its
// validity window are in bounds. The owner's session is stamped 4s further
// ahead, as another host whose clock leads would stamp it: 7s ahead of
// database time, beyond the lead, but only 4s ahead of the services' clock, so
// the session service still authenticates it. Before each refused step the
// test checks both: the session still authenticates on the services' clock,
// within the lead of it, and its stamp leads database time by more than the
// lead. Only the session lead bound on database time can then refuse:
//   - observe, by enable admission (provider_enable_service.go:78);
//   - a replayed rotation, by credential admission
//     (provider_credentials_service.go:118), since a committed command's
//     replay is decided before Work;
//   - register, by go-identity RequireSession inside Work.
//
// Sessions stamped 3s ahead of the database pass the same steps.
func TestNativeProviderAdminRefusesSessionStampedBeyondTheLead(t *testing.T) {
	x := newProviderEnableFixture(t)
	f := x.f
	app := appClockAhead{lag: 3 * time.Second}
	requireDatabaseClockSide(t, f, app, true)
	// Commit a rotation as the original owner, so its replay is decided in
	// credential admission alone.
	rotation := nativeCredentialRequestIssuedAt(t, f, "org-test-basic", x.config, x.request.ProviderID, 2, 2, time.Now())
	rotated, err := nativeCredentialService(t, x.base).ProviderCredentialsRotate(f.ctx, rotation)
	if err != nil || rotated.Version != 3 {
		t.Fatal("commit the rotation to replay", err)
	}
	steps := func(run appStampedRun, name string) map[string]error {
		out := map[string]error{}
		admin := newAppStampedAdmin(t, x, run, name+"-register")
		run.before(admin, "register")
		_, out["register"] = admin.base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://beyond-lead-"+name+".example.com", "beyond-lead-register-"+name))
		admin = newAppStampedAdmin(t, x, run, name+"-replay")
		run.before(admin, "replay")
		_, out["replay"] = nativeCredentialService(t, admin.bound).ProviderCredentialsRotate(f.ctx, rotation)
		admin = newAppStampedAdmin(t, x, run, name+"-observe")
		run.before(admin, "observe")
		_, out["observe"] = admin.enable.ObserveProviderCredentialCheckpoint(f.ctx, x.request.ProviderID, rotated.Version)
		return out
	}
	// Each refused step must see the session authenticate on the services'
	// clock, within the lead of it, and its stamp beyond the lead of database
	// time.
	beyondLead := func(admin appStampedAdmin, step string) {
		if lead := admin.stamp.Sub(app.Now()); lead > identity.MaximumStampLead {
			t.Fatalf("the session stamp led the services' clock by %v before %s", lead, step)
		}
		token, err := session.ParseToken(f.auth("org-test-basic", "owner").Bearer.Token())
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialBearer, token)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := admin.config.Sessions.Get(f.ctx, session.GetRequest{TenantID: "org-test-basic", Credential: credential}); err != nil || !got.Authenticated {
			t.Fatalf("the session service refused the session before %s: %v", step, err)
		}
		if lead := admin.stamp.Sub(databaseClock(t, f)); lead <= identity.MaximumStampLead {
			t.Fatalf("the session stamp led database time by only %v before %s", lead, step)
		}
	}
	beyond := steps(appStampedRun{app: app, organizations: app, proofAge: time.Second, stampAhead: 4 * time.Second, beforeStep: beyondLead}, "beyond")
	for step, err := range beyond {
		if !errors.Is(err, sso.ErrForbidden) {
			t.Errorf("%s admitted a session stamped beyond the lead: %v", step, err)
		}
	}
	inside := steps(appStampedRun{app: app, organizations: app, proofAge: time.Second}, "inside")
	for step, err := range inside {
		if err != nil {
			t.Errorf("%s refused a session stamped inside the lead: %v", step, err)
		}
	}
}
