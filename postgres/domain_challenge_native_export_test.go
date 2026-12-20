package postgres

import (
	"context"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

func DomainChallengeCountersForTest(t *testing.T) *riskpg.Repository {
	return domainChallengeCounters(t, "organization_risk")
}

// Test-only visibility preserves the private producer boundary until the
// Organization selected-generation proof consumer has been composed.
func NewDomainChallengeIssuerForTest(ctx context.Context, pool *database.Pool, config ProviderServiceConfig, browser ProviderUpdateBrowserConfig, crypto capabilitypg.IssuerConfig, preparation capabilitypg.IssuancePreparationConfig, intent kernel.SSODomainChallengeIntent, claim organization.DomainClaim) (*domainChallengeIssuer, error) {
	service, err := NewProviderUpdateBrowserService(pool, config, browser)
	if err != nil {
		return nil, err
	}
	store, err := newDomainChallengeGenerationStore(ctx, pool, Config{MaximumDuration: config.MaximumDuration, Envelope: config.Envelope, KeyReference: config.KeyReference})
	if err != nil {
		return nil, err
	}
	issuer, err := capabilitypg.NewIssuer(crypto)
	if err != nil {
		return nil, err
	}
	codec, err := capabilitypg.NewIssuancePreparationCodec(issuer, preparation)
	if err != nil {
		return nil, err
	}
	payload := providerLoginPayloadConfig{Envelope: config.Envelope, KeyReference: config.KeyReference, Issuer: issuer, Codec: codec, CapabilityIssuer: crypto.Crypto.Issuer, Audience: crypto.Audience}
	return newDomainChallengeIssuer(ctx, service.provider, store, payload, intent, claim, time.Hour)
}

func (p *domainChallengeIssuer) IssueForTest(ctx context.Context) (identity.CommandResult, error) {
	return p.issue(ctx)
}
