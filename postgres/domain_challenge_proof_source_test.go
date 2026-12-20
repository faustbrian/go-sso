package postgres

import (
	"context"
	"errors"
	"fmt"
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
	for _, denial := range []struct {
		classification sso.DomainObservationClass
		want           error
	}{
		{sso.DomainObservedMismatch, organization.ErrForbidden},
		{sso.DomainObservedNXDOMAIN, organization.ErrForbidden},
		{sso.DomainObservedNoData, organization.ErrForbidden},
		{sso.DomainObservedServerFailure, organization.ErrUnavailable},
		{sso.DomainObservedTimeout, organization.ErrUnavailable},
		{sso.DomainObservedTruncated, organization.ErrUnavailable},
		{sso.DomainObservedMalformed, organization.ErrUnavailable},
	} {
		class = denial.classification
		observed, err := source.ObserveDomain(t.Context(), claim)
		if !errors.Is(err, denial.want) || observed != (organization.DomainObservation{}) {
			t.Fatal("nonmatching publication returned ownership or lost its typed denial", class, err)
		}
	}
	foreign := claim
	foreign.Version++
	if _, err := source.ObserveDomain(t.Context(), foreign); !errors.Is(err, organization.ErrForbidden) || calls != 8 {
		t.Fatal("stale claim reached network", err)
	}
}

func TestDomainNativeWrappedObservationFailuresRetainTypedOutcome(t *testing.T) {
	for _, test := range []struct {
		name  string
		cause error
		want  error
	}{
		{"canceled", context.Canceled, context.Canceled},
		{"deadline", context.DeadlineExceeded, context.DeadlineExceeded},
		{"invalid", sso.ErrInvalidInput, organization.ErrInvalidInput},
		{"forbidden", sso.ErrForbidden, organization.ErrForbidden},
		{"conflict", sso.ErrConflict, organization.ErrConflict},
		{"throttled", sso.ErrThrottled, organization.ErrLimit},
		{"unavailable", sso.ErrUnavailable, organization.ErrUnavailable},
		{"unknown", errors.New("observation failed"), organization.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrapped := fmt.Errorf("selected domain observation: %w", test.cause)
			got := nativeDomainObservationError(wrapped)
			if !errors.Is(got, test.want) {
				t.Fatal("wrapped observation lost its original typed outcome", got)
			}
			if (errors.Is(test.cause, context.Canceled) || errors.Is(test.cause, context.DeadlineExceeded)) && !errors.Is(got, wrapped) {
				t.Fatal("caller cancellation context was replaced", got)
			}
		})
	}
}

func TestNativeDomainObservationTelemetryRetainsMethodAndClass(t *testing.T) {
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
	policy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "native-proof-observation", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 10, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	claim := organization.DomainClaim{TenantID: "tenant", OrganizationID: "org", ID: "claim", Domain: "example.com", Version: 1, State: organization.DomainRequested}
	selected := kernel.SSODomainChallengeIssuanceSelection{TenantID: "tenant", IssuerID: "owner", CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", Intent: kernel.SSODomainChallengeIntent{OrganizationID: "org", ClaimID: "claim", Domain: "example.com", OwnershipVersion: 2, ClaimVersion: 1, Generation: 1}, Fingerprint: [32]byte{1}, PreparationGeneration: 1, Digest: [32]byte{2}, IssuedAt: at.Add(-time.Minute), ExpiresAt: at.Add(time.Hour)}
	counters := new(sso.DomainObservationCounters)
	for _, method := range []struct {
		name   string
		method sso.DomainProofMethod
		source sso.DomainObservationSource
	}{
		{"dns", sso.DomainProofDNS, sso.DomainSourceDNS},
		{"https", sso.DomainProofHTTPS, sso.DomainSourceHTTPS},
	} {
		selected.Intent.Method = method.name
		for _, tc := range []struct {
			class      sso.DomainObservationClass
			engineErr  error
			wantResult sso.DomainObservationResultClass
			wantErr    error
		}{
			{sso.DomainObservedMatch, nil, sso.DomainResultMatch, nil},
			{sso.DomainObservedNoData, nil, sso.DomainResultNoData, organization.ErrForbidden},
			{sso.DomainObservedTimeout, sso.ErrUnavailable, sso.DomainResultTimeout, organization.ErrUnavailable},
			{"", sso.ErrUnavailable, sso.DomainResultUnclassified, organization.ErrUnavailable},
		} {
			source := nativeDomainProofSource{
				selected: selected,
				rate:     sso.DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: time.Second, Rate: rate, Policy: policy, ObservationCounters: counters},
				network:  "192.0.2.1",
				engine: nativeDomainEngineFunc(func(_ context.Context, request sso.DomainProofRequest) (sso.DomainProofObservation, error) {
					if tc.class == "" {
						return sso.DomainProofObservation{}, tc.engineErr
					}
					observation, err := sso.NewDomainProofObservation(request, tc.class, at, at.Add(time.Minute), method.source)
					if err != nil {
						t.Fatal("could not construct synthetic observation", err)
					}
					return observation, tc.engineErr
				}),
			}
			observation, err := source.ObserveDomain(t.Context(), claim)
			if !errors.Is(err, tc.wantErr) || observation.Verified != (tc.wantErr == nil) {
				t.Fatal("telemetry changed native observation result", err)
			}
			if got := counters.Count(method.method, tc.wantResult); got != 1 {
				t.Fatalf("method %d result %d count = %d, want 1", method.method, tc.wantResult, got)
			}
		}
	}
}
