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
// through identity.DeadlineInstant: a stamp may lead the reading clock by at
// most identity.MaximumStampLead, and every deadline is judged at the later of
// the two, never earlier than the clock the site reads.

// providerLoginLiveAt reports whether a record stamped on another clock is
// still live at now, and returns the instant its deadline was judged at. A
// stamp more than identity.MaximumStampLead ahead of now is refused.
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
// check that may read database time. The application clock stamped the
// session's IssuedAt, LastActivityAt and authentication time, so the session
// is judged at identity.DeadlineInstant(now, those stamps): a stamp up to
// identity.MaximumStampLead ahead of now is admitted, a later one is refused
// with ForbiddenError, and every lifetime deadline is judged no earlier than
// now.
func providerLoginSessionLifetime(record session.Session, now time.Time) (session.Lifetime, error) {
	spec, err := record.Bindings()
	if err != nil {
		return session.Lifetime{}, err
	}
	at, err := identity.DeadlineInstant(now, spec.IssuedAt, spec.LastActivityAt, providerLoginSessionAuthenticatedAt(record, spec))
	if err != nil {
		return session.Lifetime{}, identity.ForbiddenError{}
	}
	return record.Lifetime(at)
}

// providerLoginSessionAuthenticatedAt returns the authentication time
// session.Session.Lifetime evaluates freshness from.
func providerLoginSessionAuthenticatedAt(record session.Session, spec session.SessionSpec) time.Time {
	if magic, err := record.MagicLinkAuthentication().Bindings(); err == nil {
		return magic.AuthenticatedAt
	}
	if otp, err := record.OTPAuthentication().Bindings(); err == nil {
		return otp.AuthenticatedAt
	}
	if spec.Authentication.Kind == session.AuthenticationAnonymous {
		return spec.Authentication.AnonymousAt
	}
	return spec.Authentication.Proof.IssuedAt
}
