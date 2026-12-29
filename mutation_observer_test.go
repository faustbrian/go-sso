package sso_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// swappingObserver changes the saved challenge after verification loaded it
// and before the observer reads it again.
type swappingObserver struct {
	inner organization.DomainEvidenceObserver
	swap  func()
}

func (o swappingObserver) ObserveDomain(ctx context.Context, claim organization.DomainClaim) (organization.DomainObservation, error) {
	o.swap()
	return o.inner.ObserveDomain(ctx, claim)
}

// The observer refuses a saved challenge that differs from the one being
// verified, even when the replacement is otherwise valid and its capability
// still authorizes it.
func TestDomainObserverRefusesAChallengeChangedUnderIt(t *testing.T) {
	f := newDomainFlow(t, false)
	result := f.challenge(t)
	f.factory.authority.observer = swappingObserver{inner: f.observer, swap: func() {
		for key, state := range f.store.states {
			state.Challenge.IssuedAt = state.Challenge.IssuedAt.Add(-time.Second)
			f.store.states[key] = state
		}
	}}
	if out, err := f.service.VerifyDomain(t.Context(), result.Request()); err == nil || out.Proof != (organization.DomainProof{}) {
		t.Fatal("a challenge changed under the observer was verified", err)
	}
}

// A saved challenge whose capability is genuine but issued for another
// audience is refused, even with its digest, command and expiry intact.
func TestDomainObserverRefusesACapabilityForAnotherUse(t *testing.T) {
	f := newDomainFlow(t, false)
	f.store.replace = func(r sso.ChallengeRecord) sso.ChallengeRecord {
		token, err := capability.Issue(t.Context(), capability.Payload{
			Version: 1, Issuer: f.config.Issuer, Audiences: []string{"another-audience"}, Subject: string(r.ActorID),
			Resource: string(r.Claim.ID), Operation: "identity.sso.domain-proof", IssuedAt: r.IssuedAt, NotBefore: r.IssuedAt,
			ExpiresAt: r.ExpiresAt, ID: string(r.CommandID), Tenant: string(r.Claim.TenantID),
		}, f.config.Signer, capability.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(token))
		r.Capability, r.ChallengeDigest = token, hex.EncodeToString(digest[:])
		return r
	}
	result := f.challenge(t)
	if out, err := f.service.VerifyDomain(t.Context(), result.Request()); !errors.Is(err, sso.ErrForbidden) || out.Proof != (organization.DomainProof{}) {
		t.Fatal("a capability for another audience was accepted", err)
	}
}
