package oauth2

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// callbackLive reports whether a callback the coordinator observed at
// observedAt is still live at now. The coordinator may stamp observedAt on
// another clock, such as database time, so now never orders it: observedAt may
// lead now by at most identity.MaximumStampLead, and validUntil is judged at
// the later of the two, never earlier than now.
func callbackLive(now, observedAt, validUntil time.Time) bool {
	at, err := identity.DeadlineInstant(now, observedAt)
	return err == nil && at.Before(validUntil)
}
