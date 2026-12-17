package postgres

import (
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const loginClockSkew = 50 * time.Millisecond

func TestProviderLoginStartTimelyComparesOnTheRouterClock(t *testing.T) {
	app := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	input := providerLoginStartInput{
		// The application clock trails the database: Started, database time,
		// is ahead of the router's clock for the whole start.
		Started: app.Add(loginClockSkew), RouteObservedAt: app.Add(-time.Millisecond),
		Expires: app.Add(10 * time.Minute), RouteValidUntil: app.Add(20 * time.Second),
		Organization: organization.CredentialAuthorityObservation{ValidUntil: app.Add(20 * time.Second)}, MemberReadUntil: app.Add(20 * time.Second),
	}
	if !providerLoginStartTimely(input, true, app) {
		t.Fatal("an application clock trailing the database denied the login start")
	}
	if providerLoginStartTimely(input, false, input.RouteObservedAt.Add(-time.Microsecond)) {
		t.Fatal("a start checked before its route observation was admitted")
	}
	for name, now := range map[string]time.Time{"expired": input.Expires, "route expired": input.RouteValidUntil} {
		if providerLoginStartTimely(input, false, now) {
			t.Fatal("a start past its deadline was admitted:", name)
		}
	}
	if providerLoginStartTimely(input, true, input.MemberReadUntil) {
		t.Fatal("a member start past its member read deadline was admitted")
	}
	if missing := input; providerLoginStartTimely(func() providerLoginStartInput { missing.RouteObservedAt = time.Time{}; return missing }(), false, app) {
		t.Fatal("a start without a route observation was admitted")
	}
}

func TestProviderLoginCallbackMaterialInputComparesEachOnItsOwnClock(t *testing.T) {
	_, input, fixtureNow, _ := providerLoginPayloadFixture(t)
	original := providerLoginStartInput{
		Command: providerLoginStoredCommand(input.Command), Intent: input.InputFingerprint,
		ProviderID: sso.ProviderID(input.ProviderID), ProviderVersion: input.ProviderVersion, Generation: input.CredentialGeneration,
		MappingVersion: input.MappingVersion, Issuer: input.Issuer, AuthorizationEndpoint: input.Issuer + "/authorize", ClientID: input.ClientID,
		ProtocolRedirectURI: input.RedirectURI, BrowserOrigin: input.BrowserOrigin, SuccessCallback: input.SuccessCallback, ErrorCallback: input.ErrorCallback,
		Remember: input.Remember, Issued: input.IssuedAt, Expires: input.ExpiresAt,
		Proof: organization.DomainProofKey{TenantID: input.Command.TenantID, OrganizationID: organization.ID(input.OrganizationID), Domain: "enterprise.example", ExpiresAt: input.ExpiresAt},
	}
	observed := *fixtureNow // the callback lookup's database time
	inputs := func(verified time.Time) (providerLoginCallbackLookup, providerLoginCallbackAuthority) {
		found := providerLoginCallbackLookup{Row: input.rowIdentity(), ObservedAt: observed, Binding: providerLoginStoredBinding{Metadata: providerLoginBindingMetadata{Input: input}}}
		return found, providerLoginCallbackAuthority{deadline: observed.Add(15 * time.Second), organization: organization.CredentialAuthorityObservation{
			TenantID: input.Command.TenantID, OrganizationID: organization.ID(input.OrganizationID), Version: 1, CredentialVersion: 1,
			ReadStartedAt: verified, VerifiedAt: verified, ValidUntil: verified.Add(18 * time.Second),
		}}
	}

	// The application clock trails the database: the lookup's database
	// ObservedAt is ahead of the router clock.
	appBehind := observed.Add(-loginClockSkew)
	found, authority := inputs(appBehind.Add(-time.Millisecond))
	if !validProviderLoginCallbackMaterialInput(found, original, authority, appBehind) {
		t.Fatal("an application clock trailing the database refused the callback outside Work")
	}
	if !validProviderLoginCallbackMaterialInputInWork(found, original, authority, appBehind, observed.Add(time.Millisecond)) {
		t.Fatal("an application clock trailing the database refused the callback in Work")
	}

	// The database trails the application clock: the organization observation,
	// stamped on the application clock, is ahead of database time.
	appAhead := observed.Add(loginClockSkew)
	found, authority = inputs(appAhead.Add(-time.Millisecond))
	if !validProviderLoginCallbackMaterialInputInWork(found, original, authority, appAhead, observed.Add(time.Millisecond)) {
		t.Fatal("a database clock trailing the application clock refused the callback in Work")
	}

	if validProviderLoginCallbackMaterialInputInWork(found, original, authority, appAhead, observed.Add(-time.Microsecond)) {
		t.Fatal("database time before the callback lookup was accepted")
	}
	if validProviderLoginCallbackMaterialInputInWork(found, original, authority, authority.organization.VerifiedAt.Add(-time.Microsecond), observed) {
		t.Fatal("an organization observation after the application clock was accepted")
	}
	if validProviderLoginCallbackMaterialInputInWork(found, original, authority, appAhead, authority.deadline) {
		t.Fatal("database time at the callback deadline was accepted")
	}
	// Outside Work there is no database time, so the database ObservedAt is
	// deliberately not ordered against the application clock.
	earlyApp := observed.Add(-time.Second)
	found, authority = inputs(earlyApp.Add(-time.Millisecond))
	if !validProviderLoginCallbackMaterialInput(found, original, authority, earlyApp) {
		t.Fatal("the outside-Work check ordered the database ObservedAt against the application clock")
	}
}

func TestProviderLoginCallbackRiskAdmissionUsesTheRouterClock(t *testing.T) {
	app := time.Date(2026, 12, 17, 12, 0, 0, 0, time.FixedZone("app", 3600))
	p := &providerLoginCallbackPhase{providerLoginCallbackInvocation: providerLoginCallbackInvocation{
		service: &ProviderLoginService{router: &ProviderRouter{config: ProviderRouterConfig{Clock: loginFixedClock{now: app}}}}}}
	if got := p.riskAdmissionTime(); !got.Equal(app) || got.Location() != time.UTC {
		t.Fatal("the callback risk admission is not rechecked on the router's application clock", got)
	}
}

type loginFixedClock struct{ now time.Time }

func (c loginFixedClock) Now() time.Time { return c.now }
