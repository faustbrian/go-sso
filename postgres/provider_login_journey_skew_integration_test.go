//go:build integration

package postgres_test

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// TestNativeProviderLoginJourneyCompletesWhenDatabaseClockTrails runs sign-in
// start and its callback end to end with every application clock 100ms ahead
// of the database: the pre-auth flow, the login transaction and the issued
// session are stamped on the application clock and judged inside Work on
// database time.
func TestNativeProviderLoginJourneyCompletesWhenDatabaseClockTrails(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "app-clock-leading")
	requireDatabaseClockSide(t, x.start.enable.f, x.start.app, true)
	got, err := x.completion.SigninCallback(x.start.enable.f.ctx, x.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted ||
		got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed {
		t.Fatal("a database clock 100ms behind the application clock refused the sign-in callback", err)
	}
	if _, err := got.Issuance.Session.Bindings(); err != nil {
		t.Fatal("the committed sign-in issued no session", err)
	}
}

// TestNativeProviderMemberLinkJourneyCompletesWhenDatabaseClockTrails runs
// link start and its callback end to end for an existing member with every
// application clock 100ms ahead of the database.
func TestNativeProviderMemberLinkJourneyCompletesWhenDatabaseClockTrails(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "explicit-member-app-clock-leading")
	requireDatabaseClockSide(t, x.start.enable.f, x.start.app, true)
	got, err := x.completion.LinkCallback(x.start.enable.f.ctx, nativeMemberJourneyCallback(x))
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.RedirectURI != x.start.request.SuccessCallback.String() {
		t.Fatal("a database clock 100ms behind the application clock refused the link callback", err)
	}
}
