package sso_test

import (
	"errors"
	"testing"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// Each part of the claim view a challenge needs is refused alone.
func TestDomainChallengeRefusesEachClaimViewFaultAlone(t *testing.T) {
	for name, change := range map[string]func(*organization.View){
		"claim tenant":          func(v *organization.View) { v.DomainClaim.TenantID = "tenant-b" },
		"claim organization":    func(v *organization.View) { v.DomainClaim.OrganizationID = "org-b" },
		"claim id":              func(v *organization.View) { v.DomainClaim.ID = "claim-b" },
		"organization tenant":   func(v *organization.View) { v.Organization.TenantID = "tenant-b" },
		"organization id":       func(v *organization.View) { v.Organization.ID = "org-b" },
		"inactive organization": func(v *organization.View) { v.Organization.Active = false },
		"member tenant":         func(v *organization.View) { v.Actor.TenantID = "tenant-b" },
		"member organization":   func(v *organization.View) { v.Actor.OrganizationID = "org-b" },
		"unsafe member":         func(v *organization.View) { v.Actor.UserID = "" },
		"inactive member":       func(v *organization.View) { v.Actor.Active = false },
		"plain member":          func(v *organization.View) { v.Actor.Role = organization.RoleMember },
	} {
		t.Run(name, func(t *testing.T) {
			f := newDomainFlow(t, false)
			change(&f.claims.view)
			if _, err := f.service.ChallengeDomain(t.Context(), f.challengeRequest(t)); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("a claim view with one fault was challenged", err)
			}
		})
	}
	f := newDomainFlow(t, false)
	f.claims.view.Actor.Role = organization.RoleAdministrator
	if _, err := f.service.ChallengeDomain(t.Context(), f.challengeRequest(t)); err != nil {
		t.Fatal("an administrator was refused", err)
	}
}

// A verified proof records the method it was observed with, with or
// without observation counters.
func TestDomainVerificationRecordsItsMethod(t *testing.T) {
	for name, tc := range map[string]struct {
		https    bool
		counters bool
		want     organization.DomainMethod
	}{
		"DNS with counters":    {false, true, organization.DomainDNS},
		"DNS without counters": {false, false, organization.DomainDNS},
		"HTTPS":                {true, true, organization.DomainHTTPS},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDomainFlow(t, tc.https)
			if !tc.counters {
				cfg := f.config
				cfg.ObservationCounters = nil
				observer, err := sso.NewDomainObserver(cfg, f.store, f.engine)
				if err != nil {
					t.Fatal(err)
				}
				f.factory.authority.observer = observer
			}
			result := f.challenge(t)
			out, err := f.service.VerifyDomain(t.Context(), result.Request())
			if err != nil || out.Proof.Method != tc.want {
				t.Fatal("verification lost its method", out.Proof.Method, err)
			}
		})
	}
}

// A verification counts its classified observation.
func TestDomainVerificationRecordsItsObservationCount(t *testing.T) {
	f := newDomainFlow(t, false)
	result := f.challenge(t)
	if _, err := f.service.VerifyDomain(t.Context(), result.Request()); err != nil {
		t.Fatal(err)
	}
	if got := f.config.ObservationCounters.Count(sso.DomainProofDNS, sso.DomainResultMatch); got != 1 {
		t.Fatal("the matching observation was not counted", got)
	}
}

// Loading the saved challenge returns its request; a saved challenge that no
// longer validates, with the same key and actor, is refused.
func TestLoadDomainRequestReturnsOnlyAValidSavedChallenge(t *testing.T) {
	f := newDomainFlow(t, false)
	result := f.challenge(t)
	loaded, err := f.service.LoadDomainRequest(t.Context(), f.key())
	if err != nil || loaded != result.Request() {
		t.Fatal("the saved challenge was not loaded", err)
	}
	for key, state := range f.store.states {
		state.Challenge.NetworkDigest = "not-a-digest"
		f.store.states[key] = state
	}
	if request, err := f.service.LoadDomainRequest(t.Context(), f.key()); !errors.Is(err, sso.ErrForbidden) || request != (sso.DomainProofRequest{}) {
		t.Fatal("a saved challenge that no longer validates was loaded", err)
	}
}
