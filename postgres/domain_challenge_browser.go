package postgres

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// DomainChallengeAuthorization is the selected native org:sso-write policy
// owner for this domain profile, not a provider-update fallback. Evidence must
// match the exact supplied context, current actor epoch and exclusive earliest
// policy deadline. Calls run outside Work and must be bounded/concurrent-safe.
type DomainChallengeAuthorization interface {
	ObserveDomainChallengeAuthorization(context.Context, authorization.DecisionContext, uint64) (ProviderUpdateAuthorizationEvidence, error)
}

// DomainChallengeBrowserConfig selects initial DNS issuance and keyed native
// verification, and HTTPS well-known issuance only when HTTPSEngine is set.
// The original cookie/CSRF and network are trusted transport input.
// Organizations must select the same primary native owners; no external
// observer, proof, issuer, key or authority is accepted from a request. Borrowed
// owners and retained crypto keys must outlive calls and original recovery.
type DomainChallengeBrowserConfig struct {
	ProviderID              string
	TenantID                identity.TenantID
	OrganizationID, Network string
	Cookie                  authentication.BearerCredential
	CSRF                    session.CSRFToken
	CSRFKeys                []session.CSRFKey
	Authorization           DomainChallengeAuthorization
	Organizations           *organizationpg.OperationService
	Issuer                  capabilitypg.IssuerConfig
	Preparation             capabilitypg.IssuancePreparationConfig
	Engine                  sso.DomainProofEngine
	// HTTPSEngine, when set, admits the HTTPS well-known proof method; without
	// it HTTPS challenges and verifications are refused.
	HTTPSEngine    sso.DomainProofEngine
	Observation    sso.DomainObservationRateConfig
	ObservationKey [32]byte
	ChallengeTTL   time.Duration
}

// DomainChallengeBrowserService explicitly composes the initial DNS profile,
// and the HTTPS well-known profile when its engine is configured.
// It has no retained per-request state or background work. Each call reads
// current browser/organization authority and builds its own native owner.
type DomainChallengeBrowserService struct {
	provider *ProviderService
	store    *domainChallengeGenerationStore
	config   DomainChallengeBrowserConfig
	crypto   providerLoginPayloadConfig
}

func (DomainChallengeBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.DomainChallengeBrowserService(redacted)"))
}
func (DomainChallengeBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.DomainChallengeBrowserConfig(redacted)"))
}
func (DomainChallengeBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DomainChallengeBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DomainChallengeBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DomainChallengeBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewDomainChallengeBrowserService checks the installed generation schema with
// bounded primary I/O. Install its native Kernel/capability/Organization and
// request-key preparation migrations first. Omission selects no legacy fallback.
func NewDomainChallengeBrowserService(ctx context.Context, pool *database.Pool, c ProviderServiceConfig, b DomainChallengeBrowserConfig) (*DomainChallengeBrowserService, error) {
	if ctx == nil || !providerID(b.ProviderID) || b.Authorization == nil || b.Organizations == nil || b.Engine == nil || b.Observation.Clock == nil || b.Observation.Rate == nil || b.Observation.Policy.ID() == "" || b.Observation.MaximumDuration <= 0 || b.Observation.MaximumDuration > 5*time.Second || b.ObservationKey == ([32]byte{}) || b.ChallengeTTL < 15*time.Minute || b.ChallengeTTL > 24*time.Hour || b.ChallengeTTL%time.Second != 0 || len(b.CSRFKeys) < 1 || len(b.CSRFKeys) > 4 {
		return nil, sso.ErrInvalidInput
	}
	b.CSRFKeys = slices.Clone(b.CSRFKeys)
	for i, key := range b.CSRFKeys {
		if key.Version() == 0 {
			return nil, sso.ErrInvalidInput
		}
		for _, prior := range b.CSRFKeys[:i] {
			if key.Version() == prior.Version() {
				return nil, sso.ErrInvalidInput
			}
		}
	}
	provider, err := NewProviderService(pool, c, organization.Authentication{TenantID: b.TenantID, Bearer: b.Cookie}, b.Network)
	if err != nil {
		return nil, err
	}
	provider, err = provider.ForOrganization(b.OrganizationID)
	if err != nil {
		return nil, err
	}
	provider.config.Organizations, err = organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: c.MaximumDuration, Clock: c.Clock})
	if err != nil {
		return nil, err
	}
	provider.directoryBrowser = &directoryBrowserSession{token: b.CSRF, keys: b.CSRFKeys}
	store, err := newDomainChallengeGenerationStore(ctx, pool, Config{MaximumDuration: c.MaximumDuration, Envelope: c.Envelope, KeyReference: c.KeyReference})
	if err != nil {
		return nil, err
	}
	issuer, err := capabilitypg.NewIssuer(b.Issuer)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	codec, err := capabilitypg.NewIssuancePreparationCodec(issuer, b.Preparation)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	crypto := providerLoginPayloadConfig{Envelope: c.Envelope, KeyReference: c.KeyReference, Issuer: issuer, Codec: codec, CapabilityIssuer: b.Issuer.Crypto.Issuer, Audience: b.Issuer.Audience}
	// The native crypto owners copied their configurations. Do not retain the
	// caller's mutable signing/envelope-key maps on this service as a second copy.
	b.Issuer, b.Preparation = capabilitypg.IssuerConfig{}, capabilitypg.IssuancePreparationConfig{}
	return &DomainChallengeBrowserService{provider: provider, store: store, config: b, crypto: crypto}, nil
}

// DomainChallengeBrowserRequest selects generation zero -> one of an existing
// requested claim. A different ownership/claim version never rotates this slot.
type DomainChallengeBrowserRequest = sso.NativeDomainChallengeRequest

// DomainChallengePublication is committed public DNS metadata, not a bearer
// capability or domain proof. The digest covers the original native grant;
// no plaintext capability is exposed by this profile.
type DomainChallengePublication = sso.NativeDomainChallengePublication

type DomainChallengeBrowserResult = sso.NativeDomainChallengeResult

// ChallengeDomain issues only the exact initial generation. Publication is
// returned only after the actual native receipt and retained original output
// authenticate as committed. Unknown/denied outcomes contain no publication.
func (s *DomainChallengeBrowserService) ChallengeDomain(ctx context.Context, r DomainChallengeBrowserRequest) (DomainChallengeBrowserResult, error) {
	out, err := s.challengeDomainNative(ctx, r)
	return out, sso.DomainChallengeV1Error(err)
}

// challengeDomainNative is ChallengeDomain before its error is mapped onto the v1 variant.
func (s *DomainChallengeBrowserService) challengeDomainNative(ctx context.Context, r DomainChallengeBrowserRequest) (DomainChallengeBrowserResult, error) {
	var out DomainChallengeBrowserResult
	method, ok := s.domainBrowserMethod(r.Method)
	if s == nil || s.provider == nil || s.store == nil || ctx == nil || !ok || !validDomainBrowserClaim(r.ClaimID, r.Domain, r.OwnershipVersion, r.ClaimVersion, r.Method) || r.ProviderID != s.config.ProviderID || r.ProviderVersion == 0 || r.ProviderVersion == math.MaxUint64 {
		return out, sso.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.provider.config.MaximumDuration)
	defer cancel()
	admission, err := s.provider.admitProviderPolicyWrite(bounded, s.config.Authorization.ObserveDomainChallengeAuthorization)
	if err != nil {
		return out, err
	}
	bound, err := admission.session.Session.Bindings()
	if err != nil {
		return out, sso.ErrForbidden
	}
	view, err := s.provider.config.Organizations.Read(bounded, organization.Query{Operation: organization.GetDomainClaim, TenantID: s.config.TenantID, ActorID: bound.UserID, OrganizationID: organization.ID(s.config.OrganizationID), DomainClaimID: organization.ID(r.ClaimID)})
	if err != nil {
		return out, providerError(bounded, err)
	}
	if view.Organization.Version != r.OwnershipVersion || view.DomainClaim.Domain != r.Domain || view.DomainClaim.Version != r.ClaimVersion || view.DomainClaim.State != organization.DomainRequested {
		return out, sso.ErrConflict
	}
	provider, err := s.provider.observeDomainProvider(bounded, r.ProviderID, r.ProviderVersion, r.Domain)
	if err != nil {
		return out, err
	}
	intent := kernel.SSODomainChallengeIntent{OrganizationID: s.config.OrganizationID, ClaimID: r.ClaimID, Domain: r.Domain, OwnershipVersion: r.OwnershipVersion, ClaimVersion: r.ClaimVersion, Method: method, Generation: 1, ProviderID: r.ProviderID, ProviderVersion: r.ProviderVersion}
	issuer, err := newAdmittedDomainChallengeIssuer(bounded, s.provider, s.store, s.crypto, intent, view.DomainClaim, s.config.ChallengeTTL, admission)
	if err != nil {
		return out, err
	}
	issuer.provider = provider
	out.Completion, err = issuer.issue(bounded)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted {
		return out, err
	}
	selected, err := s.store.readSelectedProviderIssuance(bounded, s.config.TenantID, s.config.OrganizationID, r.ClaimID)
	if err != nil {
		return out, err
	}
	proof, err := issuer.coordinator.ObserveSSODomainChallengeIssuance(bounded, selected, issuer)
	if err != nil || !proof.Matches(selected) || selected.CommandID != out.Completion.Binding.CommandID {
		return out, sso.ErrUnavailable
	}
	if selected.Intent.Method != method {
		return out, sso.ErrUnavailable
	}
	owner := "_golib-sso." + r.Domain + "."
	if r.Method == sso.DomainProofHTTPS {
		owner = "https://" + r.Domain + "/.well-known/golib-sso"
	}
	out.Publication = DomainChallengePublication{ClaimID: r.ClaimID, Domain: r.Domain, Owner: owner, Value: "golib-sso=" + hex.EncodeToString(selected.Digest[:]), OwnershipVersion: r.OwnershipVersion, ClaimVersion: r.ClaimVersion, Generation: 1, IssuedAt: selected.IssuedAt, ExpiresAt: selected.ExpiresAt, ProviderID: r.ProviderID, ProviderVersion: r.ProviderVersion, Method: r.Method}
	return out, nil
}

// DomainVerificationBrowserRequest binds one initial selected generation to an
// original client key. Identical retries recover the original proof outcome;
// changing any semantic field, the method included, conflicts and never
// repeats the observation.
type DomainVerificationBrowserRequest = sso.NativeDomainVerificationRequest

// VerifyDomain uses the existing Organization keyed operation and proof writer.
// Only a missing-key preparation observes, by the original challenge's method
// (DNS or HTTPS), and authenticates the original native issuance. Historical
// retries only recover, including after challenge expiry.
// A committed proof is returned only after its original Work consumes the grant.
func (s *DomainChallengeBrowserService) VerifyDomain(ctx context.Context, r DomainVerificationBrowserRequest) (organization.DomainEvidenceResult, error) {
	out, err := s.verifyDomainNative(ctx, r)
	return out, sso.DomainVerifyV1Error(err)
}

// verifyDomainNative is VerifyDomain before its error is mapped onto the v1 variant.
func (s *DomainChallengeBrowserService) verifyDomainNative(ctx context.Context, r DomainVerificationBrowserRequest) (organization.DomainEvidenceResult, error) {
	var out organization.DomainEvidenceResult
	_, ok := s.domainBrowserMethod(r.Method)
	if s == nil || s.provider == nil || s.store == nil || ctx == nil || !ok || !validDomainBrowserClaim(r.ClaimID, r.Domain, r.OwnershipVersion, r.ClaimVersion, r.Method) || r.ProviderID != s.config.ProviderID || r.ProviderVersion == 0 || r.ProviderVersion == math.MaxUint64 || r.Generation != 1 || r.Key == (identity.IdempotencyKey{}) {
		return out, sso.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.provider.config.MaximumDuration)
	defer cancel()
	admission, err := s.provider.admitProviderPolicyWrite(bounded, s.config.Authorization.ObserveDomainChallengeAuthorization)
	if err != nil {
		return out, err
	}
	selected, err := s.store.readSelectedProviderIssuance(bounded, s.config.TenantID, s.config.OrganizationID, r.ClaimID)
	if err != nil {
		return out, err
	}
	// The method is part of the original challenge. A key reused with another
	// method conflicts here, before a historical key could replay its proof.
	if selected.Intent.Method != domainBrowserMethodName(r.Method) {
		return out, sso.ErrConflict
	}
	issuer := &domainChallengeIssuer{store: s.store, service: s.provider, crypto: s.crypto}
	if err := issuer.configureNativeDomainCoordinator(); err != nil {
		return out, err
	}
	engine := s.config.Engine
	if r.Method == sso.DomainProofHTTPS {
		engine = s.config.HTTPSEngine
	}
	source := &nativeDomainKeyedSource{nativeDomainProofSource: &nativeDomainProofSource{issuer: issuer, selected: selected, admission: admission, engine: engine, rate: s.config.Observation, network: s.config.Network}, expected: r}
	return s.config.Organizations.ApplySSODomainEvidence(bounded, organizationpg.SSODomainEvidenceOperationRequest{Authentication: s.provider.authentication, OrganizationID: organization.ID(s.config.OrganizationID), ClaimID: organization.ID(r.ClaimID), Domain: r.Domain, OwnershipVersion: r.OwnershipVersion, ClaimVersion: r.ClaimVersion, Generation: r.Generation, Key: r.Key, ProviderID: r.ProviderID, ProviderVersion: r.ProviderVersion}, s.config.Network, source, s.config.ObservationKey)
}

// domainBrowserMethod maps the requested proof method to its stored name. The
// HTTPS well-known method is admitted only with a configured HTTPS engine.
func (s *DomainChallengeBrowserService) domainBrowserMethod(method sso.DomainProofMethod) (string, bool) {
	switch {
	case s == nil:
		return "", false
	case method == sso.DomainProofDNS:
		return "dns", true
	case method == sso.DomainProofHTTPS && s.config.HTTPSEngine != nil:
		return "https", true
	default:
		return "", false
	}
}

func validDomainBrowserClaim(claim, domain string, ownership, version uint64, method sso.DomainProofMethod) bool {
	// Match ChallengeDomain and IssuedDomainProofSpec before the initial slot
	// can commit: a longer DNS owner could never produce a valid native proof.
	if method == sso.DomainProofDNS && len("_golib-sso."+domain+".") > 254 {
		return false
	}
	canonical, err := organization.CanonicalDomain(domain)
	return providerID(claim) && err == nil && canonical == domain && ownership > 0 && ownership < math.MaxUint64 && version == 1
}

type nativeDomainKeyedSource struct {
	*nativeDomainProofSource
	expected DomainVerificationBrowserRequest
}

func (s *nativeDomainKeyedSource) ObserveDomain(ctx context.Context, claim organization.DomainClaim) (organization.DomainObservation, error) {
	selected, r := s.selected, s.expected
	if selected.Intent.ClaimID != r.ClaimID || selected.Intent.Domain != r.Domain || selected.Intent.OwnershipVersion != r.OwnershipVersion || selected.Intent.ClaimVersion != r.ClaimVersion || selected.Intent.Generation != r.Generation || selected.Intent.ProviderID != r.ProviderID || selected.Intent.ProviderVersion != r.ProviderVersion || selected.Intent.Method != domainBrowserMethodName(r.Method) {
		return organization.DomainObservation{}, organization.ErrConflict
	}
	proof, err := s.issuer.coordinator.ObserveSSODomainChallengeIssuance(ctx, selected, s.issuer)
	if err != nil || !proof.Matches(selected) {
		return organization.DomainObservation{}, organization.ErrForbidden
	}
	provider, err := s.issuer.service.observeDomainProvider(ctx, r.ProviderID, r.ProviderVersion, r.Domain)
	if err != nil {
		return organization.DomainObservation{}, nativeDomainObservationError(err)
	}
	s.issuer.provider = provider
	return s.nativeDomainProofSource.ObserveDomain(ctx, claim)
}

func domainBrowserMethodName(method sso.DomainProofMethod) string {
	if method == sso.DomainProofHTTPS {
		return "https"
	}
	if method == sso.DomainProofDNS {
		return "dns"
	}
	return ""
}
