//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// TestNativeProviderLoginJourneyCompletesWhenDatabaseClockTrails runs a
// sign-in journey with every application clock 100ms ahead of the database.
// Its steps are a new browser pre-auth flow, sign-in start and the callback
// that issues the session, each composed on the application clock. The
// fixture's original browser is setup issued on the system clock, so its
// original start judges nothing stamped ahead of database time. Pre-auth
// issuance judges the flow's application-clock stamp inside Work on database
// time, and so does the session issued at the callback.
func TestNativeProviderLoginJourneyCompletesWhenDatabaseClockTrails(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "app-clock-leading")
	requireDatabaseClockSide(t, x.start.enable.f, x.start.app, true)
	request := x.newAttempt(t, "native-leading-clock-signin", nil, time.Time{})
	got, err := x.completion.SigninCallback(x.start.enable.f.ctx, request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted ||
		got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed {
		t.Fatal("a database clock 100ms behind the application clock refused the sign-in callback", err)
	}
	if _, err := got.Issuance.Session.Bindings(); err != nil {
		t.Fatal("the committed sign-in issued no session", err)
	}
}

// TestNativeProviderMemberLinkJourneyCompletesWhenDatabaseClockTrails runs a
// link journey for an existing member with every application clock 100ms
// ahead of the database. The member signs in again on the application clock,
// so link start judges a session stamped ahead of database time, and link
// start and its callback run on that clock.
func TestNativeProviderMemberLinkJourneyCompletesWhenDatabaseClockTrails(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "explicit-member-app-clock-leading")
	requireDatabaseClockSide(t, x.start.enable.f, x.start.app, true)
	service, browser := appStampedLinkStart(t, x, x.start.app, "leading-clock-link")
	request, err := x.newLinkAttempt(t, "native-leading-clock-link", service, browser)
	if err != nil {
		t.Fatal("a database clock 100ms behind the application clock refused link start", err)
	}
	completion, err := ssopg.NewProviderLoginCompletionService(service, x.completionConfig)
	if err != nil {
		t.Fatal("compose link completion on the application clock", err)
	}
	got, err := completion.LinkCallback(x.start.enable.f.ctx, request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.RedirectURI != x.start.request.SuccessCallback.String() {
		t.Fatal("a database clock 100ms behind the application clock refused the link callback", err)
	}
}
