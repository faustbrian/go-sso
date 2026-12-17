package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SSO sign-in reads times that two clocks stamped: the application clock
// stamps sessions, refusals, tokens and IdP-initiated arrivals, and the
// database clock stamps login transactions and callback observations. A
// not-before check belongs to the clock that stamped the time, so a check on
// the other clock never orders the two. These helpers decide such checks only
// through identity.DeadlineInstant.

// providerLoginLiveAt reports whether a record stamped on another clock is
// still live at now, and returns the instant its deadline was judged at: the
// stamp may lead now by at most identity.MaximumStampLead, and the deadline is
// judged no earlier than now.
// It is per module: submodules pin the root module by pseudo-version.
func providerLoginLiveAt(now, stamp, deadline time.Time) (time.Time, bool) {
	at, err := identity.DeadlineInstant(now, stamp)
	if err != nil || !at.Before(deadline) {
		return time.Time{}, false
	}
	return at, true
}

// providerLoginStampsOrdered reports whether a time one clock stamped may
// follow a time another clock stamped earlier in the same flow. Across clocks
// the later time may trail the earlier one by at most
// identity.MaximumStampLead.
func providerLoginStampsOrdered(later, earlier time.Time) bool {
	_, err := identity.DeadlineInstant(later, earlier)
	return err == nil
}

// providerLoginSessionLifetime evaluates an original local session at a
// check that may read database time while the application clock stamped the
// session. It judges the session at record.DeadlineInstant(now): a stamp up
// to identity.MaximumStampLead ahead of now is admitted, a later one is
// refused with ForbiddenError, and every lifetime deadline is judged no
// earlier than now. Pass the original reading, never an adjusted instant.
func providerLoginSessionLifetime(record session.Session, now time.Time) (session.Lifetime, error) {
	at, err := record.DeadlineInstant(now)
	if err != nil {
		return session.Lifetime{}, identity.ForbiddenError{}
	}
	return record.Lifetime(at)
}
