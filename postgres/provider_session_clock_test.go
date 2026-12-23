package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestProviderSessionLifetimeJudgesApplicationStampedSessionOnDatabaseTime
// covers a password session stamped on the application clock and judged by a
// check that reads database time, with the database clock on either side.
func TestProviderSessionLifetimeJudgesApplicationStampedSessionOnDatabaseTime(t *testing.T) {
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
		{name: "zero database time", mutate: justIssued, now: time.Time{}, err: identity.ErrInvalidDeadlineTime},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := providerLoginLinkTestSession(t, app, c.mutate)
			got, err := providerSessionLifetime(s, c.now)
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

// TestProviderSessionLifetimeNeverAdmitsPastADatabaseDeadline judges a
// session whose stamps trail database time: the stamps raise nothing, so
// expiry is decided exactly at database time.
func TestProviderSessionLifetimeNeverAdmitsPastADatabaseDeadline(t *testing.T) {
	now := time.Date(2026, 12, 23, 8, 31, 0, 0, time.UTC)
	s := providerLoginLinkTestSession(t, now, nil)
	want, wantErr := s.Lifetime(now)
	got, err := providerSessionLifetime(s, now)
	if !errors.Is(err, wantErr) || got != want {
		t.Fatalf("stamps behind database time changed the decision: got %+v %v, want %+v %v", got, err, want, wantErr)
	}
}

func TestProviderSessionLifetimeRefusesZeroSession(t *testing.T) {
	if got, err := providerSessionLifetime(session.Session{}, time.Now()); err == nil || got.Fresh {
		t.Fatal("a zero session was judged", got, err)
	}
}
