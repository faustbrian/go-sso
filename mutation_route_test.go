package sso_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

// Each binding a domain route needs is refused alone, and its 20-second
// window is accepted exactly.
func TestDomainRouteRefusesEachBindingAlone(t *testing.T) {
	for name, change := range map[string]func(*sso.DomainRouteBinding){
		"no provider version": func(b *sso.DomainRouteBinding) { b.ProviderVersion = 0 },
		"no credentials":      func(b *sso.DomainRouteBinding) { b.CredentialGeneration = 0 },
		"no policy version":   func(b *sso.DomainRouteBinding) { b.PolicyVersion = 0 },
		"invalid proof":       func(b *sso.DomainRouteBinding) { b.Proof.ProofVersion = 0 },
		// A nanosecond is below a credential reference time's microsecond
		// precision while every other binding still holds.
		"observed below microseconds":    func(b *sso.DomainRouteBinding) { b.ObservedAt = b.ObservedAt.Add(time.Nanosecond) },
		"valid until below microseconds": func(b *sso.DomainRouteBinding) { b.ValidUntil = b.ValidUntil.Add(time.Nanosecond) },
		"proof organization":             func(b *sso.DomainRouteBinding) { b.Proof.Key.OrganizationID = "bad org" },
		"unbounded observed":             func(b *sso.DomainRouteBinding) { b.ObservedAt = time.Time{} },
		"unbounded valid until":          func(b *sso.DomainRouteBinding) { b.ValidUntil = time.Time{} },
		"window over 20 seconds": func(b *sso.DomainRouteBinding) {
			b.ObservedAt = b.Proof.Key.ObservedAt
			b.ValidUntil = b.ObservedAt.Add(20*time.Second + time.Microsecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := routeBinding("provider-a")
			change(&b)
			if _, err := sso.NewDomainRoute(b); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("a route with one bad binding was built", err)
			}
		})
	}
	b := routeBinding("provider-a")
	b.ValidUntil = b.ObservedAt.Add(20 * time.Second)
	if _, err := sso.NewDomainRoute(b); err != nil {
		t.Fatal("a 20-second route window was refused", err)
	}
}

// Route selection accepts 128 choices and refuses 129 as a conflict.
func TestSelectDomainRouteChoiceBound(t *testing.T) {
	request, err := sso.NewDomainRouteRequest("tenant-a", "example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	choices := make([]sso.DomainRoute, 129)
	for i := range choices {
		choices[i] = makeRoute(t, sso.ProviderID(fmt.Sprintf("provider-%d", i)))
	}
	if route, err := sso.SelectDomainRoute(request, "provider-0", choices[:128], routeTime.Add(time.Second)); err != nil || route.Value != "provider-0" {
		t.Fatalf("128 choices did not select provider-0: %q, %v", route.Value, err)
	}
	if _, err := sso.SelectDomainRoute(request, "provider-0", choices, routeTime.Add(time.Second)); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("129 choices were not refused as a conflict", err)
	}
}
