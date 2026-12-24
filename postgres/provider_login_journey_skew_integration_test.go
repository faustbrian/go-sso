//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// TestNativeProviderLoginJourneyCompletesWhenDatabaseClockTrails runs a
// sign-in journey with every application clock 100ms and 4s ahead of the
// database. Its steps are a new browser pre-auth flow, sign-in start and the
// callback that issues the session, each composed on the application clock.
// The fixture's original browser is setup issued on the system clock, so its
// original start judges nothing stamped ahead of database time. Pre-auth
// issuance, sign-in start and the callback each judge the new flow, stamped on
// the application clock, against database time. With the 4s lead the test
// checks after start and after the callback that the flow's stamp still led
// database time, so the callback's own judgement is reached under skew.
func TestNativeProviderLoginJourneyCompletesWhenDatabaseClockTrails(t *testing.T) {
	for _, c := range []struct {
		mode       string
		checkAhead bool
	}{
		{mode: "app-clock-leading"},
		{mode: "app-clock-leading-4s", checkAhead: true},
	} {
		t.Run(c.mode, func(t *testing.T) {
			x := newNativeCallbackJourneyFixture(t, c.mode)
			f := x.start.enable.f
			requireDatabaseClockSide(t, f, x.start.app, true)
			// The new flow is stamped no earlier than this application-clock
			// reading.
			stamp := x.start.app.Now()
			stillAhead := func(step string) {
				if !c.checkAhead {
					return
				}
				if now := databaseClock(t, f); !now.Before(stamp) {
					t.Fatalf("database time caught up with the flow's stamp by %s", step)
				}
			}
			request := x.newAttempt(t, "native-leading-clock-signin", nil, time.Time{})
			stillAhead("the end of start")
			got, err := x.completion.SigninCallback(f.ctx, request)
			stillAhead("the end of the callback")
			if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted ||
				got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed {
				t.Fatal("a database clock behind the application clock refused the sign-in callback", err)
			}
			if _, err := got.Issuance.Session.Bindings(); err != nil {
				t.Fatal("the committed sign-in issued no session", err)
			}
		})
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
