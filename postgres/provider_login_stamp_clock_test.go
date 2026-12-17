package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// One clock stamps a time and the other reads now. The reading clock may
// trail the stamp by up to identity.MaximumStampLead, and the deadline is
// judged no earlier than either.
func TestProviderLoginLiveAtJudgesAStampFromTheOtherClock(t *testing.T) {
	stamp := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	deadline := stamp.Add(20 * time.Second)
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"reading clock trails the stamp by 100ms", stamp.Add(-100 * time.Millisecond), true},
		{"reading clock trails by the maximum lead", stamp.Add(-identity.MaximumStampLead), true},
		{"reading clock trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"reading clock after the stamp", stamp.Add(time.Second), true},
		{"reading clock at the deadline", deadline, false},
		{"reading clock after the deadline", deadline.Add(time.Nanosecond), false},
		{"zero reading clock", time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, live := providerLoginLiveAt(tc.now, stamp, deadline)
			if live != tc.want {
				t.Fatalf("providerLoginLiveAt(%v) = %v, want %v", tc.now, live, tc.want)
			}
			if live && (at.Before(tc.now) || at.Before(stamp)) {
				t.Fatalf("deadline judged at %v, before the reading clock or the stamp", at)
			}
		})
	}
	if _, live := providerLoginLiveAt(stamp, time.Time{}, deadline); live {
		t.Fatal("zero stamp admitted")
	}
}

func TestProviderLoginStampsOrderedAcrossClocks(t *testing.T) {
	earlier := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		later time.Time
		want  bool
	}{
		{"later stamp trails by 100ms", earlier.Add(-100 * time.Millisecond), true},
		{"later stamp trails by the maximum lead", earlier.Add(-identity.MaximumStampLead), true},
		{"later stamp trails beyond the maximum lead", earlier.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"later stamp follows", earlier.Add(time.Second), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := providerLoginStampsOrdered(tc.later, earlier); got != tc.want {
				t.Fatalf("providerLoginStampsOrdered = %v, want %v", got, tc.want)
			}
		})
	}
}

// The application clock stamps a pending IdP-initiated arrival; database
// time reads and completes it.
func TestSAMLIDPPendingArrivalJudgedOnDatabaseTime(t *testing.T) {
	a := samlIDPPendingArrivalForTest()
	for _, tc := range []struct {
		name     string
		database time.Time
		want     bool
	}{
		{"database trails the arrival by 100ms", a.IssuedAt.Add(-100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", a.IssuedAt.Add(-identity.MaximumStampLead - time.Microsecond), false},
		{"database at the arrival expiry", a.ExpiresAt, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := samlIDPPendingObservedWithin(tc.database, a.IssuedAt, a.ExpiresAt); got != tc.want {
				t.Fatalf("confirmation read admitted = %v, want %v", got, tc.want)
			}
			if got := samlIDPPendingCompletedWithin(tc.database, a); got != tc.want {
				t.Fatalf("completion admitted = %v, want %v", got, tc.want)
			}
			r := samlIDPPendingArrivalRowForTest(a)
			completed := tc.database
			r.CompletedAt, r.CompletionCommand = &completed, []byte("complete-command")
			r.Envelope, r.KeyVersion, r.BrowserDigest, r.FormDigest = nil, nil, nil, nil
			if got := classifySAMLIDPPendingArrivalRow(a, r) == kernel.RecoveryCommitted; got != tc.want {
				t.Fatalf("recovery committed = %v, want %v", got, tc.want)
			}
		})
	}
}

// The application clock stamps received tokens; the database stamped the
// login transaction they belong to.
func TestProviderLoginTokensReceivedWhileTheDatabaseLeads(t *testing.T) {
	issued := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	expires := issued.Add(10 * time.Minute)
	for _, tc := range []struct {
		name     string
		received time.Time
		want     bool
	}{
		{"application trails the transaction by 100ms", issued.Add(-100 * time.Millisecond), true},
		{"application trails beyond the maximum lead", issued.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"received at the transaction expiry", expires, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := providerLoginLiveAt(tc.received, issued, expires); got != tc.want {
				t.Fatalf("tokens admitted = %v, want %v", got, tc.want)
			}
		})
	}
}

// The application clock stamps the original local session; a member-link
// check reads database time, which may trail those stamps.
func TestProviderLoginSessionLifetimeJudgesApplicationStampsOnDatabaseTime(t *testing.T) {
	stamped := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	original := providerLoginLinkTestSession(t, stamped, func(spec *session.SessionSpec) { spec.LastActivityAt = stamped })
	for _, tc := range []struct {
		name     string
		database time.Time
		want     bool
	}{
		{"database trails the session by 100ms", stamped.Add(-100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", stamped.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the idle expiry", stamped.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := providerLoginSessionLifetime(original, tc.database)
			if (err == nil) != tc.want {
				t.Fatalf("session admitted = %v, want %v (%v)", err == nil, tc.want, err)
			}
		})
	}
}

// The database stamps the member's consent instant; the original session it
// consents with was stamped on the application clock moments later.
func TestProviderLoginLinkPayloadAdmitsConsentTrailingTheSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		lead time.Duration
		want bool
	}{
		{"session stamped 100ms after consent", 100 * time.Millisecond, true},
		{"session stamped beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, anonymous, now, _ := providerLoginPayloadFixture(t)
			original := providerLoginLinkTestSession(t, *now, func(spec *session.SessionSpec) {
				spec.LastActivityAt = anonymous.IssuedAt.Add(tc.lead)
			})
			input := providerLoginLinkTestInput(t, anonymous, original, nil)
			_, err := c.generate(context.Background(), input, 1, risk.PreparedAuthenticationAdmission{})
			if (err == nil) != tc.want {
				t.Fatalf("member consent admitted = %v, want %v (%v)", err == nil, tc.want, err)
			}
		})
	}
}
