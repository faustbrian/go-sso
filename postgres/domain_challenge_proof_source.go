package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
)

// One immutable native source lends observation and current selection to the
// existing Organization proof command. It owns neither a proof table nor a
// replay journal. The original issuer remains the only secret capability owner.
type nativeDomainProofSource struct {
	issuer    *domainChallengeIssuer
	selected  kernel.SSODomainChallengeIssuanceSelection
	admission providerAdmission
	engine    sso.DomainProofEngine
	rate      sso.DomainObservationRateConfig
	network   string
}

var _ organizationpg.SSODomainEvidenceSource = (*nativeDomainProofSource)(nil)

func (s *nativeDomainProofSource) request(claim organization.DomainClaim) (sso.DomainProofRequest, error) {
	if s == nil || claim.TenantID != s.selected.TenantID || string(claim.OrganizationID) != s.selected.Intent.OrganizationID || string(claim.ID) != s.selected.Intent.ClaimID || claim.Domain != s.selected.Intent.Domain || claim.Version != s.selected.Intent.ClaimVersion || claim.State != organization.DomainRequested {
		return sso.DomainProofRequest{}, organization.ErrForbidden
	}
	method := sso.DomainProofDNS
	if s.selected.Intent.Method == "https" {
		method = sso.DomainProofHTTPS
	} else if s.selected.Intent.Method != "dns" {
		return sso.DomainProofRequest{}, organization.ErrForbidden
	}
	request, err := sso.NewIssuedDomainProofRequest(sso.IssuedDomainProofSpec{Claim: claim, ActorID: s.selected.IssuerID, CommandID: s.selected.CommandID, Method: method, ChallengeDigest: hex.EncodeToString(s.selected.Digest[:]), IssuedAt: s.selected.IssuedAt, ExpiresAt: s.selected.ExpiresAt, OwnershipVersion: s.selected.Intent.OwnershipVersion, Generation: s.selected.Intent.Generation})
	if err != nil {
		return sso.DomainProofRequest{}, organization.ErrForbidden
	}
	return request, nil
}

func (s *nativeDomainProofSource) ObserveDomain(ctx context.Context, claim organization.DomainClaim) (organization.DomainObservation, error) {
	request, err := s.request(claim)
	if err != nil {
		return organization.DomainObservation{}, err
	}
	if ctx == nil || s.engine == nil || s.rate.Clock == nil {
		return organization.DomainObservation{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.rate.MaximumDuration)
	defer cancel()
	now := s.rate.Clock.Now()
	if now.Before(request.IssuedAt()) || !now.Before(request.ExpiresAt()) {
		return organization.DomainObservation{}, organization.ErrForbidden
	}
	if err := sso.AdmitIssuedDomainObservation(bounded, s.rate, request, s.network); err != nil {
		return organization.DomainObservation{}, nativeDomainObservationError(err)
	}
	observed, err := s.engine.Observe(bounded, request)
	if counters := s.rate.ObservationCounters; counters != nil {
		counters.Record(sso.ProjectDomainObservationResult(request, observed, err))
	}
	if err != nil {
		return organization.DomainObservation{}, nativeDomainObservationError(err)
	}
	if err := bounded.Err(); err != nil {
		return organization.DomainObservation{}, err
	}
	now = s.rate.Clock.Now()
	expectedSource := sso.DomainSourceDNS
	method := organization.DomainDNS
	if request.Method() == sso.DomainProofHTTPS {
		expectedSource = sso.DomainSourceHTTPS
		method = organization.DomainHTTPS
	}
	if observed.Request() != request || observed.Source() != expectedSource || observed.ObservedAt().Before(request.IssuedAt()) || observed.ObservedAt().After(now) || !now.Before(observed.ExpiresAt()) || observed.ExpiresAt().After(request.ExpiresAt()) {
		return organization.DomainObservation{}, organization.ErrForbidden
	}
	switch observed.Classification() {
	case sso.DomainObservedMatch:
		return organization.DomainObservation{Claim: claim, Method: method, ObservedAt: observed.ObservedAt(), ExpiresAt: observed.ExpiresAt(), Verified: true}, nil
	case sso.DomainObservedMismatch, sso.DomainObservedNXDOMAIN, sso.DomainObservedNoData:
		return organization.DomainObservation{}, organization.ErrForbidden
	case sso.DomainObservedServerFailure, sso.DomainObservedTimeout, sso.DomainObservedTruncated, sso.DomainObservedMalformed:
		return organization.DomainObservation{}, organization.ErrUnavailable
	default:
		return organization.DomainObservation{}, organization.ErrUnavailable
	}
}

func nativeDomainObservationError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, sso.ErrInvalidInput):
		return organization.ErrInvalidInput
	case errors.Is(err, sso.ErrForbidden):
		return organization.ErrForbidden
	case errors.Is(err, sso.ErrConflict):
		return organization.ErrConflict
	case errors.Is(err, sso.ErrThrottled):
		return organization.ErrLimit
	default:
		return organization.ErrUnavailable
	}
}

func (s *nativeDomainProofSource) PrepareSelectedDomainEvidenceConsumption(ctx context.Context, binding identity.CommandBinding, claim organization.DomainClaim, proof organization.DomainProof) (kernel.SSODomainChallengeConsumption, kernel.SSODomainChallengeIssuanceSelection, error) {
	var zero kernel.SSODomainChallengeConsumption
	request, err := s.request(claim)
	if err != nil || s.issuer == nil || s.issuer.coordinator == nil {
		return zero, kernel.SSODomainChallengeIssuanceSelection{}, organization.ErrForbidden
	}
	method := organization.DomainDNS
	if request.Method() == sso.DomainProofHTTPS {
		method = organization.DomainHTTPS
	}
	if proof.TenantID != claim.TenantID || proof.OrganizationID != claim.OrganizationID || proof.ClaimID != claim.ID || proof.Domain != claim.Domain || proof.ClaimVersion != claim.Version || proof.ProofVersion != 1 || proof.Revoked || proof.Method != method || proof.ObservedAt.Before(request.IssuedAt()) || proof.ExpiresAt.After(request.ExpiresAt()) {
		return zero, kernel.SSODomainChallengeIssuanceSelection{}, organization.ErrForbidden
	}
	prepared, err := s.issuer.coordinator.PrepareSSODomainChallengeConsumption(ctx, binding, s.selected, s.issuer)
	return prepared, s.selected, err
}

func (s *nativeDomainProofSource) RequireSelectedDomainEvidence(ctx context.Context, w kernel.Work, owner kernel.SSODomainEvidenceConsumptionContributor, command identity.Command, preparation kernel.SSODomainChallengeConsumption, selected kernel.SSODomainChallengeIssuanceSelection, organizationVersion uint64) error {
	if s == nil || s.issuer == nil || s.issuer.service == nil || selected != s.selected || (organizationVersion != selected.Intent.OwnershipVersion && organizationVersion-1 != selected.Intent.OwnershipVersion) {
		return sso.ErrForbidden
	}
	service := s.issuer.service
	if service.directoryBrowser == nil || !service.directoryBrowser.valid(s.admission.session.Session, true) {
		return sso.ErrForbidden
	}
	if err := w.RequireSSODomainEvidenceConsumption(ctx, owner, command, preparation, selected); err != nil {
		return err
	}
	spec, ok := command.Feature()
	if !ok {
		return sso.ErrForbidden
	}
	// Organization owns the aggregate/claim locks and successor version. Reuse
	// only the current native browser identity/deadline here: replaying the old
	// aggregate credential observation after its proof write would reject its
	// own legitimate exact successor. This does not bypass Organization admission.
	if err := requireProviderAdminSessionIdentity(ctx, w, owner, command, service.config, s.admission, spec.Binding); err != nil {
		return err
	}
	if err := requireProviderAdminSessionDeadline(ctx, w, s.admission, true); err != nil {
		return err
	}
	if selected.Intent.ProviderID != "" {
		if err := s.issuer.provider.require(ctx, w, service, selected.Intent); err != nil {
			return err
		}
	}
	rows, err := w.Query(ctx, `SELECT true FROM sso.domain_challenge_generation_slots s
 JOIN sso.domain_challenge_generation_history h
 USING(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.claim_id=$3
 AND s.generation=$4::numeric AND s.ownership_version=$5::numeric AND s.claim_version=$6::numeric
 AND s.canonical_domain=$7 AND h.method=$8 AND h.actor_id=$9 AND h.command_id=$10
 AND h.fingerprint=$11 AND h.preparation_generation=$12::numeric AND h.challenge_digest=$13
 AND h.issued_at=$14::timestamptz AND h.expires_at=$15::timestamptz
 AND clock_timestamp()>=h.issued_at AND clock_timestamp()<h.expires_at FOR SHARE OF s,h`,
		string(selected.TenantID), selected.Intent.OrganizationID, selected.Intent.ClaimID, strconv.FormatUint(selected.Intent.Generation, 10), strconv.FormatUint(selected.Intent.OwnershipVersion, 10), strconv.FormatUint(selected.Intent.ClaimVersion, 10), selected.Intent.Domain, selected.Intent.Method, string(selected.IssuerID), string(selected.CommandID), selected.Fingerprint[:], strconv.FormatUint(selected.PreparationGeneration, 10), selected.Digest[:], selected.IssuedAt, selected.ExpiresAt)
	var current bool
	if err := oneDomainChallengeGenerationRow(rows, err, &current); err != nil {
		return err
	}
	if !current {
		return sso.ErrForbidden
	}
	return nil
}
