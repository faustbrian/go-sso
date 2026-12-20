package postgres

import (
	"context"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// The native composition creates one invocation owner only after authenticating
// its original cookie, CSRF, organization management and bounded policy decision.
// The requested claim is still fenced by Organization in Apply and final Work.
func newDomainChallengeIssuer(ctx context.Context, s *ProviderService, store *domainChallengeGenerationStore, crypto providerLoginPayloadConfig, intent kernel.SSODomainChallengeIntent, claim organization.DomainClaim, ttl time.Duration) (*domainChallengeIssuer, error) {
	if ctx == nil || s == nil || store == nil || store.pool != s.pool || s.config.Counters == nil || s.directoryBrowser == nil || crypto.Issuer == nil || crypto.Codec == nil || ttl < time.Second || ttl > 24*time.Hour || ttl%time.Second != 0 || claim.TenantID != s.authentication.TenantID || string(claim.OrganizationID) != intent.OrganizationID || string(claim.ID) != intent.ClaimID || claim.Domain != intent.Domain || claim.Version != intent.ClaimVersion || claim.State != organization.DomainRequested {
		return nil, sso.ErrInvalidInput
	}
	admission, err := s.admitUpdate(ctx)
	if err != nil {
		return nil, err
	}
	return newAdmittedDomainChallengeIssuer(ctx, s, store, crypto, intent, claim, ttl, admission)
}

func newAdmittedDomainChallengeIssuer(ctx context.Context, s *ProviderService, store *domainChallengeGenerationStore, crypto providerLoginPayloadConfig, intent kernel.SSODomainChallengeIntent, claim organization.DomainClaim, ttl time.Duration, admission providerAdmission) (*domainChallengeIssuer, error) {
	command, err := domainChallengeOriginalCommand(s, admission.session.Session, intent)
	if err != nil {
		return nil, err
	}
	spec, _ := command.Feature()
	command, counters, err := s.config.Counters.PrepareCommandCounters(command, risk.Subject{Actor: string(spec.Binding.UserID), Resource: spec.Binding.RecordID, Network: s.network}, admission.verified)
	if err != nil {
		return nil, err
	}
	at := admission.verified.UTC().Truncate(time.Second)
	p := &domainChallengeIssuer{store: store, command: command, intent: intent, crypto: crypto, issuedAt: at, expiresAt: at.Add(ttl), service: s, admission: admission, claim: claim, counter: counters}
	if err := p.configureNativeDomainCoordinator(); err != nil {
		return nil, err
	}
	return p, nil
}

// The closed historical authentication path registers the same native issuer
// type and codec, without constructing a historical command or exposing secret
// output. Only Kernel can lend the retained original ciphertext to that owner.
func (p *domainChallengeIssuer) configureNativeDomainCoordinator() error {
	s, crypto := p.service, p.crypto
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return err
	}
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{s.directory, s.config.Counters, audits, lifecycle, p, crypto.Issuer})
	if err != nil {
		return err
	}
	p.coordinator, err = kernel.NewCoordinator(s.pool, p.registry, s.config.Coordinator)
	if err != nil {
		return err
	}
	return nil
}
