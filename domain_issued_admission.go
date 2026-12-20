package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"time"

	"github.com/faustbrian/go-clock"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// DomainObservationRateConfig borrows the deployment's fail-closed limiter for
// bounded pre-network admission. It does not replace protected command counters
// or authenticate issuance. The limiter and clock must outlive concurrent calls.
type DomainObservationRateConfig struct {
	Clock           clock.Clock
	MaximumDuration time.Duration
	Rate            *ratelimit.Service
	Policy          ratelimit.Policy
	// ObservationCounters optionally retains redacted engine result telemetry.
	// The native observer records it after observation, not during admission.
	ObservationCounters *DomainObservationCounters
}

// AdmitIssuedDomainObservation applies the existing tenant, organization,
// domain and hashed-network limits before observing one native issued request.
// network is trusted canonical transport input, not a forwarded request header.
// Throttling and limiter failure grant no observation or ownership authority.
func AdmitIssuedDomainObservation(ctx context.Context, config DomainObservationRateConfig, request DomainProofRequest, network string) error {
	ip, err := netip.ParseAddr(network)
	if ctx == nil || !request.native || request.Validate() != nil || err != nil || ip.String() != network || config.Clock == nil || config.Rate == nil || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute || config.Policy.ID() == "" || config.Policy.FailureMode() != ratelimit.FailClosed || config.Policy.Algorithm() == ratelimit.Concurrency {
		return ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, config.MaximumDuration)
	defer cancel()
	digest := sha256.Sum256([]byte(network))
	return admitDomain(bounded, DomainConfig{Clock: config.Clock, Rate: config.Rate, RatePolicy: config.Policy}, request.Claim(), hex.EncodeToString(digest[:]))
}
