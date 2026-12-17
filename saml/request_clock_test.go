package saml

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The coordinator stamps the original request on database time while Now
// comes from the application clock.
func TestRequestLiveJudgesIssuedAtFromAnotherClock(t *testing.T) {
	issued := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	expires := issued.Add(5 * time.Minute)
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"clock trails the request by 100ms", issued.Add(-100 * time.Millisecond), true},
		{"clock trails beyond the maximum lead", issued.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"clock at the deadline", expires, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := requestLive(tc.now, issued, expires); got != tc.want {
				t.Fatalf("requestLive = %v, want %v", got, tc.want)
			}
		})
	}
}
