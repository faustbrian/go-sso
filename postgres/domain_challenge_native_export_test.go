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
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

func DomainChallengeCountersForTest(t *testing.T) *riskpg.Repository {
	return domainChallengeCounters(t, "organization_risk")
}

type DomainChallengeIssuerForTest = domainChallengeIssuer

func (p *domainChallengeIssuer) PublicationForTest(ctx context.Context) (string, string, error) {
	selected, err := p.store.readSelectedIssuance(ctx, p.claim.TenantID, string(p.claim.OrganizationID), string(p.claim.ID))
	if err != nil {
		return "", "", err
	}
	provenance, err := p.coordinator.ObserveSSODomainChallengeIssuance(ctx, selected, p)
	if err != nil || !provenance.Matches(selected) {
		return "", "", sso.ErrForbidden
	}
	source := nativeDomainProofSource{selected: selected}
	request, err := source.request(p.claim)
	if err != nil {
		return "", "", err
	}
	return "_golib-sso." + request.Claim().Domain + ".", "golib-sso=" + request.ChallengeDigest(), nil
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

func (p *domainChallengeIssuer) PrepareDomainProofForTest(ctx context.Context, organizations *organizationpg.Service, engine sso.DomainProofEngine, rate sso.DomainObservationRateConfig, observationKey [32]byte, expectedGeneration uint64) (*organizationpg.DomainEvidenceService, organization.DomainEvidenceCommand, error) {
	selected, err := p.store.readSelectedIssuance(ctx, p.claim.TenantID, string(p.claim.OrganizationID), string(p.claim.ID))
	if err != nil {
		return nil, organization.DomainEvidenceCommand{}, err
	}
	if selected.Intent.Generation != expectedGeneration {
		return nil, organization.DomainEvidenceCommand{}, sso.ErrConflict
	}
	provenance, err := p.coordinator.ObserveSSODomainChallengeIssuance(ctx, selected, p)
	if err != nil || !provenance.Matches(selected) {
		return nil, organization.DomainEvidenceCommand{}, sso.ErrForbidden
	}
	admission, err := p.service.admitUpdate(ctx)
	if err != nil {
		return nil, organization.DomainEvidenceCommand{}, err
	}
	source := &nativeDomainProofSource{issuer: p, selected: selected, admission: admission, engine: engine, rate: rate, network: p.service.network}
	commandID, err := identity.NewCommandID()
	if err != nil {
		return nil, organization.DomainEvidenceCommand{}, err
	}
	return organizations.PrepareSSODomainEvidence(ctx, organization.DomainEvidenceRequest{Claim: organization.DomainClaimRequest{Authentication: p.service.authentication, CommandID: commandID, OrganizationID: p.claim.OrganizationID, ClaimID: p.claim.ID, Domain: p.claim.Domain, OrganizationVersion: selected.Intent.OwnershipVersion, ClaimVersion: selected.Intent.ClaimVersion, CorrelationID: string(commandID)}}, p.service.network, source, observationKey, p.service.config.Coordinator)
}
