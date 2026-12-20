package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
	"github.com/faustbrian/go-sso"
)

type nativeDomainEngineFunc func(context.Context, sso.DomainProofRequest) (sso.DomainProofObservation, error)

func (f nativeDomainEngineFunc) Observe(ctx context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
	return f(ctx, r)
}

func TestDomainNativeProofObservationBindsGenerationAndDeniesMismatch(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Second)
	limiter, err := memory.New(memory.Options{MaxKeys: 32, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	rate, err := ratelimit.NewService(limiter)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "native-proof", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 10, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	claim := organization.DomainClaim{TenantID: "tenant", OrganizationID: "org", ID: "claim", Domain: "example.com", Version: 1, State: organization.DomainRequested}
	selected := kernel.SSODomainChallengeIssuanceSelection{TenantID: "tenant", IssuerID: "owner", CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", Intent: kernel.SSODomainChallengeIntent{OrganizationID: "org", ClaimID: "claim", Domain: "example.com", OwnershipVersion: 2, ClaimVersion: 1, Generation: 1, Method: "dns"}, Fingerprint: [32]byte{1}, PreparationGeneration: 1, Digest: [32]byte{2}, IssuedAt: at.Add(-time.Minute), ExpiresAt: at.Add(time.Hour)}
	class := sso.DomainObservedMatch
	var calls int
	source := &nativeDomainProofSource{selected: selected, rate: sso.DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: time.Second, Rate: rate, Policy: policy}, network: "192.0.2.1", engine: nativeDomainEngineFunc(func(ctx context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
		calls++
		if r.Generation() != 1 || r.OwnershipVersion() != 2 || r.Claim() != claim {
			t.Fatal("engine lost exact native generation")
		}
		return sso.NewDomainProofObservation(r, class, at, at.Add(time.Minute), sso.DomainSourceDNS)
	})}
	observed, err := source.ObserveDomain(t.Context(), claim)
	if err != nil || !observed.Verified || observed.Claim != claim {
		t.Fatal("matching publication did not yield bounded observation", err)
	}
	class = sso.DomainObservedMismatch
	if _, err := source.ObserveDomain(t.Context(), claim); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("wrong publication accepted", err)
	}
	class = sso.DomainObservedTimeout
	if _, err := source.ObserveDomain(t.Context(), claim); !errors.Is(err, organization.ErrUnavailable) {
		t.Fatal("unavailable DNS returned ownership", err)
	}
	foreign := claim
	foreign.Version++
	if _, err := source.ObserveDomain(t.Context(), foreign); !errors.Is(err, organization.ErrForbidden) || calls != 3 {
		t.Fatal("stale claim reached network", err)
	}
}
