package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestSessionLifetimeAcrossJudgesApplicationStampedSessionOnDatabaseTime pins
// the go-identity contract the provider admission sites rely on: a password
// session stamped on the application clock and judged with LifetimeAcross by
// a check that reads database time, with the database clock on either side.
func TestSessionLifetimeAcrossJudgesApplicationStampedSessionOnDatabaseTime(t *testing.T) {
	app := time.Date(2026, 12, 23, 8, 31, 0, 0, time.UTC)
	justIssued := func(spec *session.SessionSpec) {
		spec.Authentication.Proof.IssuedAt = app.Add(-time.Second)
		spec.Authentication.Proof.ExpiresAt = app.Add(time.Minute)
		spec.IssuedAt, spec.LastActivityAt = app, app
	}
	// The idle lifetime of providerLoginLinkTestSession is one hour, so this
	// session expires 50ms after app.
	nearlyIdle := func(spec *session.SessionSpec) {
		last := app.Add(-time.Hour + 50*time.Millisecond)
		spec.Authentication.Proof.IssuedAt = last.Add(-time.Second)
		spec.Authentication.Proof.ExpiresAt = last.Add(time.Minute)
		spec.IssuedAt, spec.LastActivityAt = last, last
	}
	// FreshFor is fifteen minutes, so this session stops being fresh 10ms
	// after app.
	nearlyStale := func(spec *session.SessionSpec) {
		spec.Authentication.Proof.IssuedAt = app.Add(-15*time.Minute + 10*time.Millisecond)
		spec.Authentication.Proof.ExpiresAt = app.Add(time.Minute)
		spec.IssuedAt, spec.LastActivityAt = app, app
	}
	// The session was issued ten minutes ago and used just now on the
	// application clock, so only its last activity leads database time.
	recentlyUsed := func(spec *session.SessionSpec) {
		spec.Authentication.Proof.IssuedAt = app.Add(-10*time.Minute - time.Second)
		spec.Authentication.Proof.ExpiresAt = app.Add(-9 * time.Minute)
		spec.IssuedAt, spec.LastActivityAt = app.Add(-10*time.Minute), app
	}
	for _, c := range []struct {
		name   string
		mutate func(*session.SessionSpec)
		now    time.Time
		fresh  bool
		err    error
	}{
		{name: "database trails by 80ms", mutate: justIssued, now: app.Add(-80 * time.Millisecond), fresh: true},
		{name: "database trails by exactly the stamp lead", mutate: justIssued, now: app.Add(-identity.MaximumStampLead), fresh: true},
		{name: "database trails beyond the stamp lead", mutate: justIssued, now: app.Add(-identity.MaximumStampLead - time.Microsecond), err: identity.ErrStampAhead},
		{name: "database leads by 80ms", mutate: justIssued, now: app.Add(80 * time.Millisecond), fresh: true},
		{name: "database leads past idle expiry", mutate: nearlyIdle, now: app.Add(50 * time.Millisecond), err: session.ErrExpired},
		{name: "database before idle expiry", mutate: nearlyIdle, now: app.Add(49 * time.Millisecond), fresh: false},
		{name: "database leads past the freshness end", mutate: nearlyStale, now: app.Add(10 * time.Millisecond), fresh: false},
		{name: "database trails into the freshness window", mutate: nearlyStale, now: app.Add(-80 * time.Millisecond), fresh: true},
		{name: "last activity leads database time by 80ms", mutate: recentlyUsed, now: app.Add(-80 * time.Millisecond), fresh: true},
		{name: "zero database time", mutate: justIssued, now: time.Time{}, err: identity.ErrInvalidDeadlineTime},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := providerLoginLinkTestSession(t, app, c.mutate)
			got, err := s.LifetimeAcross(c.now)
			if c.err != nil {
				if !errors.Is(err, c.err) || got.Fresh {
					t.Fatalf("got fresh=%t err=%v, want %v", got.Fresh, err, c.err)
				}
				return
			}
			if err != nil || got.Fresh != c.fresh {
				t.Fatalf("got fresh=%t err=%v, want fresh=%t", got.Fresh, err, c.fresh)
			}
		})
	}
}

// TestSessionLifetimeAcrossNeverAdmitsPastADatabaseDeadline judges a session
// whose stamps trail database time: the stamps raise nothing, so expiry is
// decided exactly at database time.
func TestSessionLifetimeAcrossNeverAdmitsPastADatabaseDeadline(t *testing.T) {
	now := time.Date(2026, 12, 23, 8, 31, 0, 0, time.UTC)
	s := providerLoginLinkTestSession(t, now, nil)
	want, wantErr := s.Lifetime(now)
	got, err := s.LifetimeAcross(now)
	if !errors.Is(err, wantErr) || got != want {
		t.Fatalf("stamps behind database time changed the decision: got %+v %v, want %+v %v", got, err, want, wantErr)
	}
}

func TestSessionLifetimeAcrossRefusesZeroSession(t *testing.T) {
	if got, err := (session.Session{}).LifetimeAcross(time.Now()); err == nil || got.Fresh {
		t.Fatal("a zero session was judged", got, err)
	}
}

// TestEnforcementSessionTimelyAcceptsDatabaseStampsOnTheApplicationClock
// judges a password and TOTP session on an application clock 80ms behind the
// database time that stamped the session and its factor.
func TestEnforcementSessionTimelyAcceptsDatabaseStampsOnTheApplicationClock(t *testing.T) {
	database := time.Date(2026, 12, 23, 8, 31, 0, 0, time.UTC)
	stamped := func(spec *session.SessionSpec) {
		spec.Authentication.Proof.IssuedAt = database.Add(-time.Second)
		spec.Authentication.Proof.ExpiresAt = database.Add(time.Minute)
		spec.IssuedAt, spec.LastActivityAt = database, database
	}
	s := providerLoginLinkTestSession(t, database, stamped)
	evaluated := database.Add(-80 * time.Millisecond)
	started := evaluated.Add(-5 * time.Millisecond)
	const factorAge = 5 * time.Minute
	for _, c := range []struct {
		name                         string
		verified, started, evaluated time.Time
		want                         bool
	}{
		{name: "session and factor 80ms ahead", verified: database, started: started, evaluated: evaluated, want: true},
		{name: "factor beyond the stamp lead", verified: evaluated.Add(identity.MaximumStampLead + time.Microsecond), started: started, evaluated: evaluated, want: false},
		{name: "evaluated before the admission started", verified: database, started: evaluated.Add(time.Microsecond), evaluated: evaluated, want: false},
		// The factor is verified at evaluated, so only the session's own lead
		// can refuse.
		{name: "session beyond the stamp lead", verified: database.Add(-identity.MaximumStampLead - time.Microsecond), started: database.Add(-identity.MaximumStampLead - time.Second), evaluated: database.Add(-identity.MaximumStampLead - time.Microsecond), want: false},
		{name: "zero factor time", verified: time.Time{}, started: started, evaluated: evaluated, want: false},
		// The factor's age limit passes 40ms after evaluated but 40ms before
		// the session's database-time stamp, so it is fresh at evaluated and
		// stale at the instant the session is judged.
		{name: "factor stale at the session stamp, fresh at evaluated", verified: database.Add(-factorAge - 40*time.Millisecond), started: started, evaluated: evaluated, want: false},
		{name: "factor fresh at the session stamp", verified: database.Add(-factorAge + 40*time.Millisecond), started: started, evaluated: evaluated, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := enforcementSessionTimely(s, session.MFAAuthenticationSpec{VerifiedAt: c.verified}, factorAge, c.started, c.evaluated); got != c.want {
				t.Fatalf("got %t, want %t", got, c.want)
			}
		})
	}
	stale := providerLoginLinkTestSession(t, database, func(spec *session.SessionSpec) {
		stamped(spec)
		spec.Authentication.Proof.IssuedAt = database.Add(-15 * time.Minute)
	})
	if enforcementSessionTimely(stale, session.MFAAuthenticationSpec{VerifiedAt: database}, factorAge, started, evaluated) {
		t.Fatal("a session no longer fresh at its latest stamp was admitted")
	}
}
