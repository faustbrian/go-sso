//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// appStampedLinkStart signs the existing member in again on app, as a real
// password sign-in on that host does, and composes link start on app. It
// returns the start service and the member's browser.
func appStampedLinkStart(t *testing.T, x nativeCallbackJourneyFixture, app clock.Clock, suffix string) (*ssopg.ProviderLoginService, ssopg.ProviderLinkBrowser) {
	t.Helper()
	s := x.start
	f, tenant := s.enable.f, s.config.TenantID
	f.seedSession(t, tenant, nativeLinkMember, "-"+suffix, app.Now().UTC().Truncate(time.Microsecond), time.Second)
	bearer := f.auth(string(tenant), string(nativeLinkMember)).Bearer
	sessions := trailingClockSessions(t, f, app)
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sessions.Get(f.ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil || !got.Authenticated {
		t.Fatal("read the app-stamped member session", err)
	}
	spec, err := got.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	// The same CSRF key as the fixture's link start.
	csrfKey, err := session.NewCSRFKey(1, bytes.Repeat([]byte{0xd1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: tenant, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := state.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	nativeCallbackJourneyExec(t, s, `UPDATE organization_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{Schema}','2'),'{CSRF}',$3::jsonb) WHERE tenant_id=$1 AND session_id=$2`, string(tenant), spec.SessionID, encoded)
	config := s.config
	policy := kernel.CommandQueryPolicy{Authorization: nativeMemberJourneyPolicy{}, Clock: app, PolicyVersion: 1}
	config.Coordinator.AdmissionPolicy, config.Coordinator.QueryPolicy = &policy, &policy
	config.RequestKeys, err = kernel.NewRequestKeyConfig("native-sso-login", [32]byte{0xa2}, policy)
	if err != nil {
		t.Fatal(err)
	}
	service, err := ssopg.NewProviderLoginServiceWithLink(newProviderRouterWithClock(t, s.enable, app), config, ssopg.ProviderLinkConfig{
		ConfigurationID: "native-member-link-v1", Sessions: *sessions, Profile: f.profile,
		LookupKeys: []session.DigestKey{f.key}, CSRFKeys: []session.CSRFKey{csrfKey},
	})
	if err != nil {
		t.Fatal("compose link start on the application clock", err)
	}
	return service, ssopg.ProviderLinkBrowser{Session: bearer, CSRF: csrf, Origin: s.browser.Origin, Network: s.browser.Network, Device: s.browser.Device}
}

// TestNativeProviderMemberLinkStartAdmitsAppStampedSessionWhenDatabaseTrails
// starts an account link on an application clock 80ms and 4s ahead of the
// database, right after the member signed in on that clock. Link start judged
// the session, and the payload its consent instant, on database time, before
// the session's issue stamp, and refused it. The beyond-stamp-lead case checks
// only the outcome: link start still refuses a session stamped further ahead
// of the database than identity.MaximumStampLead. Its whole application clock
// runs that far ahead, so the organization observation and RequireSession
// refuse it too; it does not isolate the lead bound at possesses or at the
// payload's consent check.
func TestNativeProviderMemberLinkStartAdmitsAppStampedSessionWhenDatabaseTrails(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "explicit-member")
	for _, c := range []struct {
		name  string
		lag   time.Duration
		admit bool
	}{
		{name: "database-trails-80ms", lag: 80 * time.Millisecond, admit: true},
		{name: "database-trails-4s", lag: 4 * time.Second, admit: true},
		{name: "beyond-stamp-lead", lag: identity.MaximumStampLead + 2*time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			app := appClockAhead{lag: c.lag}
			requireDatabaseClockSide(t, x.start.enable.f, app, true)
			service, browser := appStampedLinkStart(t, x, app, "link-"+c.name)
			request := x.start.request
			request.CommandID = commandID(t)
			key, err := identity.NewIdempotencyKey([]byte("native-link-start-clock-" + c.name))
			if err != nil {
				t.Fatal(err)
			}
			request.IdempotencyKey = key
			got, err := service.LinkStart(x.start.enable.f.ctx, request, browser)
			if c.admit && (err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted) {
				t.Fatal("link start refused a member session stamped on the application clock", err)
			}
			if !c.admit && (!errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome == identity.CommitOutcomeCommitted) {
				t.Fatal("link start admitted a session stamped beyond the lead", err)
			}
		})
	}
}
