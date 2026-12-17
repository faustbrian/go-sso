package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

type fixedTestClock struct{ now time.Time }

func (c fixedTestClock) Now() time.Time { return c.now }

func TestCredentialCheckpointWindowStaysWithinSpanWhenDatabaseClockTrails(t *testing.T) {
	appStarted := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	// The database clock trails the application clock by 11ms, as measured on a
	// container clock, and was read 2ms after the application started.
	verified := appStarted.Add(-11 * time.Millisecond).Add(2 * time.Millisecond)
	a := providerAdmission{started: appStarted, verified: verified, until: appStarted.Add(20 * time.Second)}
	binding := sso.CredentialCheckpointBinding{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ProviderVersion: 2, Generation: 1}

	binding.ObservedAt, binding.ExpiresAt = a.verified, a.until
	if _, err := sso.NewCredentialCheckpoint(binding); err == nil {
		t.Fatal("the scenario must exceed the checkpoint span without the database-time bound")
	}
	binding.ObservedAt, binding.ExpiresAt = a.credentialCheckpointWindow(a.until)
	if _, err := sso.NewCredentialCheckpoint(binding); err != nil || binding.ObservedAt != verified || binding.ExpiresAt.After(a.until) {
		t.Fatal("a trailing database clock produced an invalid credential checkpoint", err)
	}
	if observed, expires := a.credentialCheckpointWindow(verified.Add(time.Second)); observed != verified || !expires.Equal(verified.Add(time.Second)) {
		t.Fatal("an earlier cutoff was extended", expires)
	}
}

func TestEnableObservationsOrderedComparesEachOnItsOwnClock(t *testing.T) {
	app := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	verified := app.Add(-11 * time.Millisecond)
	a := providerAdmission{verified: verified, clock: fixedTestClock{now: app}}
	// The domain proof was observed on the application clock 5ms ago, which is
	// after the trailing database time of this admission.
	if !a.enableObservationsOrdered(verified.Add(-time.Second), app.Add(-5*time.Millisecond)) {
		t.Fatal("a trailing database clock rejected a domain proof observed before admission")
	}
	if a.enableObservationsOrdered(verified.Add(time.Microsecond), app.Add(-time.Second)) {
		t.Fatal("a credential checkpoint observed after admission was accepted")
	}
	if a.enableObservationsOrdered(verified, app.Add(time.Microsecond)) {
		t.Fatal("a domain proof observed after admission was accepted")
	}
	if (providerAdmission{verified: verified}).enableObservationsOrdered(verified, app) {
		t.Fatal("an admission without its clock was accepted")
	}
}
