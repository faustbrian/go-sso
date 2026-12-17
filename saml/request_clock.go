package saml

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// requestLive reports whether an original request is live at now. The
// coordinator may stamp the request's IssuedAt on another clock than the one
// that reads now, such as database time, so now never orders it: IssuedAt may
// lead now by at most identity.MaximumStampLead, and deadline is judged at the
// later of the two, never earlier than now.
func requestLive(now, issuedAt, deadline time.Time) bool {
	at, err := identity.DeadlineInstant(now, issuedAt)
	return err == nil && at.Before(deadline)
}
