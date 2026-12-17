package oauth2

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The coordinator stamps ObservedAt on database time while the service reads
// its own clock.
func TestCallbackLiveJudgesObservedAtFromAnotherClock(t *testing.T) {
	observed := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	validUntil := observed.Add(20 * time.Second)
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"clock trails the observation by 100ms", observed.Add(-100 * time.Millisecond), true},
		{"clock trails beyond the maximum lead", observed.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"clock at the deadline", validUntil, false},
		{"zero clock", time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := callbackLive(tc.now, observed, validUntil); got != tc.want {
				t.Fatalf("callbackLive = %v, want %v", got, tc.want)
			}
		})
	}
}
