package sso

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

func TestIssuedDomainObservationAdmissionExhaustsBeforeNetwork(t *testing.T) {
	limiter, err := memory.New(memory.Options{MaxKeys: 16, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	rate, err := ratelimit.NewService(limiter)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "issued-domain", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 1, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	request := testProofRequest()
	request, err = NewIssuedDomainProofRequest(IssuedDomainProofSpec{Claim: request.Claim(), ActorID: "actor", CommandID: request.CommandID(), Method: request.Method(), ChallengeDigest: request.ChallengeDigest(), IssuedAt: request.IssuedAt(), ExpiresAt: request.ExpiresAt(), OwnershipVersion: 1, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	config := DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: time.Second, Rate: rate, Policy: policy}
	if err := AdmitIssuedDomainObservation(t.Context(), config, request, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := AdmitIssuedDomainObservation(t.Context(), config, request, "192.0.2.1"); !errors.Is(err, ErrThrottled) {
		t.Fatal("exhausted native observation admitted", err)
	}
	if err := AdmitIssuedDomainObservation(t.Context(), config, testProofRequest(), "192.0.2.2"); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("legacy request selected native admission", err)
	}
}
