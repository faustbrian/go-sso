package sso_test

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

// Enable and disable requests refuse each version and provider fault alone.
func TestProviderLifecycleRequestsRefuseEachFaultAlone(t *testing.T) {
	for name, change := range map[string]func(*sso.ProviderEnableRequest){
		"invalid provider":   func(r *sso.ProviderEnableRequest) { r.ProviderID = "bad provider" },
		"version zero":       func(r *sso.ProviderEnableRequest) { r.ExpectedVersion = 0 },
		"version at the top": func(r *sso.ProviderEnableRequest) { r.ExpectedVersion = math.MaxUint64 },
		"proof organization": func(r *sso.ProviderEnableRequest) { r.DomainProofCheckpoint.Key.OrganizationID = "bad org" },
		"proof claim":        func(r *sso.ProviderEnableRequest) { r.DomainProofCheckpoint.Key.ClaimID = "bad claim" },
	} {
		t.Run("enable "+name, func(t *testing.T) {
			r := enableRequest(t)
			change(&r)
			if err := r.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("an enable request with one fault validated", err)
			}
		})
	}
	for name, change := range map[string]func(*sso.ProviderDisableRequest){
		"invalid provider":   func(r *sso.ProviderDisableRequest) { r.ProviderID = "bad provider" },
		"version zero":       func(r *sso.ProviderDisableRequest) { r.ExpectedVersion = 0 },
		"version at the top": func(r *sso.ProviderDisableRequest) { r.ExpectedVersion = math.MaxUint64 },
	} {
		t.Run("disable "+name, func(t *testing.T) {
			r := disableRequest(t, sso.ActiveTransactionDrain)
			change(&r)
			if err := r.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("a disable request with one fault validated", err)
			}
		})
	}
}

// Recovery exclusion sets compare as multisets: one duplicate does not
// stand in for another member.
func TestSameRecoveryExclusionsCountsDuplicates(t *testing.T) {
	a := enforcementExclusion(t, "org-a", "admin-One")
	b := enforcementExclusion(t, "org-a", "admin-Two")
	if !sso.SameRecoveryExclusions([]sso.RecoveryExclusion{a, b}, []sso.RecoveryExclusion{b, a}) {
		t.Fatal("the same set in another order did not match")
	}
	if sso.SameRecoveryExclusions([]sso.RecoveryExclusion{a, b}, []sso.RecoveryExclusion{a, a}) {
		t.Fatal("a duplicate stood in for another member")
	}
}

// Retry guidance includes MaxRetryAfter itself.
func TestRetryDelayIncludesItsMaximum(t *testing.T) {
	if got := (sso.UnavailableError{RetryAfter: sso.MaxRetryAfter}).RetryDelay(); got != sso.MaxRetryAfter {
		t.Fatal("the maximum retry delay was dropped", got)
	}
}

// Discovery accepts a timeout of exactly five seconds and refuses a missing
// owner or a non-positive timeout alone.
func TestNewDiscoveryServiceBounds(t *testing.T) {
	owner := panickingDiscovery{}
	if _, err := sso.NewDiscoveryService(5*time.Second, owner); err != nil {
		t.Fatal("a five-second discovery timeout was refused", err)
	}
	for name, build := range map[string]func() (*sso.Service, error){
		"no owner":     func() (*sso.Service, error) { return sso.NewDiscoveryService(time.Second, nil) },
		"zero timeout": func() (*sso.Service, error) { return sso.NewDiscoveryService(0, owner) },
		"over five seconds": func() (*sso.Service, error) {
			return sso.NewDiscoveryService(5*time.Second+time.Nanosecond, owner)
		},
	} {
		if svc, err := build(); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal(name, "built a discovery service", err)
		}
	}
}

// A break-glass reason that starts with an unsafe rune is refused.
func TestBreakGlassReasonRefusesALeadingUnsafeRune(t *testing.T) {
	if err := sso.ValidateBreakGlassReason("\u202ereason"); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a leading bidirectional override was accepted", err)
	}
	if err := sso.ValidateBreakGlassReason(strings.Repeat("r", 8)); err != nil {
		t.Fatal("a plain reason was refused", err)
	}
}
