package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// providerSessionLifetime evaluates s for a check that read now on database
// time. A password session is stamped on the application clock, and OTP,
// magic-link and anonymous sessions on database time, so database time can
// trail the session's own stamps. identity.DeadlineInstant judges the session
// at now, or at its latest stamp when that is later and leads now by no more
// than identity.MaximumStampLead: such a session counts as issued now, and its
// expiry and freshness are never judged earlier than database time.
func providerSessionLifetime(s session.Session, now time.Time) (session.Lifetime, error) {
	spec, err := s.Bindings()
	if err != nil {
		return session.Lifetime{}, err
	}
	stamps := []time.Time{spec.IssuedAt, spec.LastActivityAt}
	authenticated := spec.Authentication.Proof.IssuedAt
	if spec.Authentication.Kind == session.AuthenticationAnonymous {
		authenticated = spec.Authentication.AnonymousAt
	}
	// A zero authentication instant adds no stamp; Lifetime itself refuses a
	// session whose authentication instant is invalid.
	if !authenticated.IsZero() {
		stamps = append(stamps, authenticated)
	}
	at, err := identity.DeadlineInstant(now, stamps...)
	if err != nil {
		return session.Lifetime{}, err
	}
	return s.Lifetime(at)
}
