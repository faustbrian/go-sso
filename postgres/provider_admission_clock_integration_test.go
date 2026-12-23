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

// organizationWorkRefusal is the refusal go-organization still returns inside
// Work when the organization observation was stamped on an application clock
// ahead of the database: requireCredentialAuthority validates its VerifiedAt
// on database time (go-organization/postgres
// credentialauthority/credential_authority.go:177). The interim markers that
// use it become hard assertions with the go-organization fix.
var organizationWorkRefusal = sso.ErrForbidden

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
	if errors.Is(err, organizationWorkRefusal) {
		// Interim: the enable service observes the organization on the leading
		// application clock, which go-organization refuses inside Work.
		t.Skip("interim: go-organization credential_authority.go:177 refused enablement inside Work:", err)
	}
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
// password sign-in does. Each service judges that session inside Work on
// database time.
type appStampedAdmin struct {
	base, bound, enable *ssopg.ProviderService
	config              ssopg.ProviderServiceConfig
}

// newAppStampedAdmin issues the owner a session stamped at app's now, with its
// proof issued proofAge earlier, and composes the provider services on app.
// Callers act on it at once, so the stamp still leads a database clock that
// trails app by little more than the time a request takes.
func newAppStampedAdmin(t *testing.T, x providerEnableFixture, app clock.Clock, suffix string, proofAge time.Duration) appStampedAdmin {
	t.Helper()
	f := x.f
	config := x.config
	config.Clock, config.Sessions = app, trailingClockSessions(t, f, app)
	// A deployment's organization repository reads the same clock as its
	// provider service.
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: app})
	if err != nil {
		t.Fatal(err)
	}
	config.Organizations = repository
	f.seedSession(t, "org-test-basic", "owner", "-"+suffix, app.Now().UTC().Truncate(time.Microsecond), proofAge)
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
	return appStampedAdmin{base: base, bound: bound, enable: enable, config: config}
}

// requireDatabaseClockSide fails the test unless the database clock is on the
// expected side of app. Without it the skew cannot be reached, and a passing
// run would prove nothing.
func requireDatabaseClockSide(t *testing.T, f *orgFixture, app clock.Clock, databaseTrails bool) {
	t.Helper()
	var trails bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp() < $1`, app.Now()).Scan(&trails); err != nil || trails != databaseTrails {
		t.Fatal("the database clock is on the wrong side of the application clock", databaseTrails, err)
	}
}

// appStampedAdminSteps are the administrative steps an owner who signed in on
// the application clock runs. observe is the enable service's credential
// checkpoint read, which admits the session without Work; the others commit
// in Work.
var appStampedAdminSteps = []string{"register", "rotate", "observe", "enable"}

// runAppStampedAdmin runs each step for an owner who signed in on app just
// before it, and returns each step's error. Rotation targets the fixture's
// provider at version 2; observe and enable target the version it leaves.
func runAppStampedAdmin(t *testing.T, x providerEnableFixture, app clock.Clock, name string, proofAge time.Duration) map[string]error {
	t.Helper()
	f := x.f
	out := map[string]error{}
	admin := newAppStampedAdmin(t, x, app, name+"-register", proofAge)
	_, out["register"] = admin.base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://app-stamped-"+name+".example.com", "app-stamped-register-"+name))

	admin = newAppStampedAdmin(t, x, app, name+"-rotate", proofAge)
	// The caller seals the reference on its own clock.
	rotate := nativeCredentialRequestIssuedAt(t, f, "org-test-basic", admin.config, x.request.ProviderID, 2, 2, app.Now())
	version := x.request.ExpectedVersion
	rotated, err := nativeCredentialService(t, admin.bound).ProviderCredentialsRotate(f.ctx, rotate)
	if out["rotate"] = err; err == nil {
		version = rotated.Version
	}

	admin = newAppStampedAdmin(t, x, app, name+"-observe", proofAge)
	request := x.request
	request.ExpectedVersion = version
	checkpoint, err := admin.enable.ObserveProviderCredentialCheckpoint(f.ctx, x.request.ProviderID, version)
	if out["observe"] = err; err == nil {
		request.CredentialCheckpoint = checkpoint
	}
	// A refused attempt must not leave its key behind for a later one.
	if request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("app-stamped-enable-" + name)); err != nil {
		t.Fatal(err)
	}
	admin = newAppStampedAdmin(t, x, app, name+"-enable", proofAge)
	enabled, err := admin.enable.ProviderEnable(f.ctx, request)
	if err == nil && !enabled.Provider.Enabled {
		t.Fatal("enablement returned a disabled provider")
	}
	out["enable"] = err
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
// and refused it while database time was still before its issue stamp; a
// two-second lead keeps the stamp ahead of database time for the whole
// request on any machine.
//
// Interim: while the database trails, go-organization still refuses the
// organization observation inside Work (organizationWorkRefusal), so a
// trailing case lets register, rotate and enable refuse with exactly that
// error. observe, which does not enter Work, must succeed.
func TestNativeProviderAdminAdmitsAppStampedSessionAcrossClocks(t *testing.T) {
	inWork := map[string]bool{"register": true, "rotate": true, "enable": true}
	for _, c := range []struct {
		name           string
		app            clock.Clock
		databaseTrails bool
	}{
		{name: "database-trails-80ms", app: appClockAhead{lag: 80 * time.Millisecond}, databaseTrails: true},
		{name: "database-trails-2s", app: appClockAhead{lag: 2 * time.Second}, databaseTrails: true},
		{name: "database-leads-80ms", app: appClockTrailing{lag: 80 * time.Millisecond}, databaseTrails: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newProviderEnableFixture(t)
			requireDatabaseClockSide(t, x.f, c.app, c.databaseTrails)
			got := runAppStampedAdmin(t, x, c.app, c.name, time.Second)
			admitted := true
			for _, step := range appStampedAdminSteps {
				switch err := got[step]; {
				case err == nil:
				case c.databaseTrails && inWork[step] && errors.Is(err, organizationWorkRefusal):
					admitted = false
					t.Logf("interim: go-organization credential_authority.go:177 refused %s inside Work: %v", step, err)
				default:
					t.Errorf("%s refused an app-stamped session: %v", step, err)
				}
			}
			if admitted {
				requireProvider(t, x, true, 4)
			}
		})
	}
}

// TestNativeProviderAdminRefusesAppStampedSessionOutsideItsBounds keeps the
// tolerance bounded. A session stamped further ahead of database time than
// identity.MaximumStampLead is refused by every step, and one whose
// authentication is no longer fresh at database time by every step that
// requires a fresh session; API registration does not. Each refusal is paired
// on the same fixture with a session just inside the bound, which the
// Work-free checkpoint read admits.
func TestNativeProviderAdminRefusesAppStampedSessionOutsideItsBounds(t *testing.T) {
	x := newProviderEnableFixture(t)
	for _, c := range []struct {
		name                 string
		lag, inside          time.Duration
		proofAge, insideAge  time.Duration
		registrationNotFresh bool
	}{
		{name: "beyond-stamp-lead", lag: identity.MaximumStampLead + time.Second, inside: identity.MaximumStampLead - time.Second,
			proofAge: time.Second, insideAge: time.Second},
		{name: "stale-at-database-time", lag: 2 * time.Second, inside: 2 * time.Second,
			proofAge: 15*time.Minute + time.Second, insideAge: 15*time.Minute - time.Second, registrationNotFresh: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			app := appClockAhead{lag: c.lag}
			requireDatabaseClockSide(t, x.f, app, true)
			got := runAppStampedAdmin(t, x, app, c.name, c.proofAge)
			for _, step := range appStampedAdminSteps {
				if step == "register" && c.registrationNotFresh {
					continue
				}
				if !errors.Is(got[step], sso.ErrForbidden) {
					t.Errorf("%s admitted a session outside its bounds: %v", step, got[step])
				}
			}
			control := newAppStampedAdmin(t, x, appClockAhead{lag: c.inside}, c.name+"-inside", c.insideAge)
			if _, err := control.enable.ObserveProviderCredentialCheckpoint(x.f.ctx, x.request.ProviderID, x.request.ExpectedVersion); err != nil {
				t.Errorf("a session just inside the bound was refused: %v", err)
			}
		})
	}
	// The refusals changed nothing: the provider is still disabled at the
	// version the fixture left.
	requireProvider(t, x, false, 2)
}
