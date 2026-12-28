package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderEnableBrowserConfig selects one original browser cookie and trusted
// organization. Cookie is never bearer transport; the transport must reject
// mixed credentials and enforce the exact Origin. CSRFKeys selects 1..4 distinct
// eligible keys. Authority owns current fresh org:sso-write enablement approval.
// Dependencies remain caller-owned and must support concurrent calls.
type ProviderEnableBrowserConfig struct {
	TenantID                identity.TenantID
	Network, OrganizationID string
	Cookie                  authentication.BearerCredential
	CSRF                    session.CSRFToken
	CSRFKeys                []session.CSRFKey
	Authority               ProviderEnableAuthorization
}

// ProviderEnableOAuth2BrowserConfig selects the separate static OAuth2 browser
// enablement profile. Browser retains the original cookie, CSRF and fresh
// enablement policy. DisableAuthority selects the existing native disable owner
// required by OAuth2 activation; it is not invoked as enablement consent.
// Apply the existing protocol registry and login-transaction migrations first,
// and select protocol-aware registry consumers for this primary. Selection is
// trusted composition only, never a request field. Dependencies remain borrowed.
type ProviderEnableOAuth2BrowserConfig struct {
	Browser          ProviderEnableBrowserConfig
	DisableAuthority ProviderDisableAuthorization
}

func (ProviderEnableOAuth2BrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderEnableOAuth2BrowserConfig(redacted)"))
}
func (ProviderEnableOAuth2BrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderEnableOAuth2BrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (ProviderEnableBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderEnableBrowserConfig(redacted)"))
}
func (ProviderEnableBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderEnableBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderEnableBrowserRequest selects one disabled static provider version and
// exact canonical verified domain. It carries no authority, checkpoints, secret
// material or command ID. Preserve all fields and Key across retries: only the
// first missing-key preparation observes readiness, and subsequent invocations
// restore its original checkpoint custody without renewal.
type ProviderEnableBrowserRequest struct {
	ProviderID      string
	ExpectedVersion uint64
	Domain          string
	Key             identity.IdempotencyKey
}

func (ProviderEnableBrowserRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderEnableBrowserRequest(redacted)"))
}
func (ProviderEnableBrowserRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderEnableBrowserRequest(redacted)")
}
func (ProviderEnableBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderEnableBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (r ProviderEnableBrowserRequest) validate() error {
	domain, err := organization.CanonicalDomain(r.Domain)
	if !providerID(r.ProviderID) || r.ExpectedVersion == 0 || r.ExpectedVersion == math.MaxUint64 || r.Key == (identity.IdempotencyKey{}) || err != nil || domain != r.Domain {
		return sso.ErrInvalidInput
	}
	return nil
}

// ProviderEnableBrowserService exposes one configured native static provider
// enablement profile. The original constructor selects OIDC; the separate
// OAuth2 and SAML constructors select only their named protocol, never
// mixed-profile request routing.
// Each invocation, including recovery, reauthenticates original cookie/CSRF
// custody and current fresh organization authority. Readiness is selected on
// this pool's primary only for the existing native missing-key preparation.
// The service is safe for concurrent calls and performs no provider network I/O.
type ProviderEnableBrowserService struct {
	provider *ProviderService
	protocol string
}

func (ProviderEnableBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderEnableBrowserService(redacted)"))
}
func (ProviderEnableBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderEnableBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderEnableBrowserService performs only local selection and validation.
// Install the existing OIDC provider/credential/enablement, organization proof,
// session CSRF, authority, prepared-request, audit and outbox migrations first.
// The existing enablement owner selects this pool's primary organization reader;
// Work fences original session, authority and readiness. No grant is issued.
// The pool, session owner, envelope and authorization owner must outlive it.
func NewProviderEnableBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderEnableBrowserConfig) (*ProviderEnableBrowserService, error) {
	if b.Authority == nil || len(b.CSRFKeys) < 1 || len(b.CSRFKeys) > 4 {
		return nil, sso.ErrInvalidInput
	}
	keys := slices.Clone(b.CSRFKeys)
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, sso.ErrInvalidInput
		}
		for _, previous := range keys[:i] {
			if previous.Version() == key.Version() {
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
	provider, err = provider.WithProviderEnableAuthorization(b.Authority)
	if err != nil {
		return nil, err
	}
	provider.directoryBrowser = &directoryBrowserSession{token: b.CSRF, keys: keys}
	return &ProviderEnableBrowserService{provider: provider}, nil
}

// NewProviderEnableOAuth2BrowserService selects only static OAuth2 enablement
// with the existing protocol registry and native disable authorization owner.
// It retains every original cookie, CSRF and fresh enablement check from the
// OIDC constructor, performs no I/O, and does not expose disablement, credential
// rotation, registration or login operations. The old OIDC profile is unchanged.
func NewProviderEnableOAuth2BrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderEnableOAuth2BrowserConfig) (*ProviderEnableBrowserService, error) {
	service, err := NewProviderEnableBrowserService(pool, c, b.Browser)
	if err != nil {
		return nil, err
	}
	provider, err := service.provider.WithOAuthRegistration()
	if err != nil {
		return nil, err
	}
	provider, err = provider.WithProviderDisableAuthorization(b.DisableAuthority)
	if err != nil {
		return nil, err
	}
	return &ProviderEnableBrowserService{provider: provider, protocol: providerProtocolOAuth2}, nil
}

// ProviderEnable executes or recovers one exact original keyed intent under
// the single constructor-selected protocol.
// Current cookie, CSRF, freshness and org:sso-write authority remain mandatory
// before any disclosure. Historical success is not current login authority.
// An unknown or uncommitted attempt is handled only by the existing coordinator;
// this method never replaces its checkpoints or starts a second command.
func (s *ProviderEnableBrowserService) ProviderEnable(ctx context.Context, r ProviderEnableBrowserRequest) (sso.ProviderEnableResult, error) {
	out, err := s.providerEnableNative(ctx, r)
	return out, sso.ProviderEnableV1Error(err)
}

// providerEnableNative is ProviderEnable before its error is mapped onto the v1 variant.
func (s *ProviderEnableBrowserService) providerEnableNative(ctx context.Context, r ProviderEnableBrowserRequest) (sso.ProviderEnableResult, error) {
	if s == nil || s.provider == nil || ctx == nil || r.validate() != nil {
		return sso.ProviderEnableResult{}, sso.ErrInvalidInput
	}
	provider := s.provider
	protocol := providerProtocolOIDC
	if s.protocol == providerProtocolOAuth2 {
		if !provider.oauthRegistration || provider.disableAuthorization == nil {
			return sso.ProviderEnableResult{}, sso.ErrForbidden
		}
		protocol = providerProtocolOAuth2
	}
	if s.protocol == providerProtocolSAML {
		if provider.samlOrigin == "" || provider.samlValidator == nil || provider.samlSigningValidator == nil || provider.disableAuthorization == nil {
			return sso.ProviderEnableResult{}, sso.ErrForbidden
		}
		protocol = providerProtocolSAML
	}
	ctx, cancel := context.WithTimeout(ctx, provider.config.MaximumDuration)
	defer cancel()
	a, err := provider.admitEnable(ctx)
	if err != nil {
		return sso.ProviderEnableResult{}, err
	}
	intent, err := provider.providerEnableBrowserIntentForProtocol(r, protocol)
	if err != nil {
		return sso.ProviderEnableResult{}, err
	}
	selected := providerEnable{request: sso.ProviderEnableRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, IdempotencyKey: r.Key}}
	p := &ProviderContributor{service: provider, request: providerCommandInput{OrganizationID: provider.updateOrganization, protocol: protocol}, admission: a, intent: intent, enable: &selected, browserEnable: &r}
	defer func() { clear(p.configuration); clear(selected.predecessor.configuration) }()
	return provider.executeProviderEnable(ctx, p, r.Key)
}

func providerEnableBrowserDisclosureError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, category := range []error{context.Canceled, context.DeadlineExceeded, sso.ErrForbidden} {
		if errors.Is(err, category) {
			return category
		}
	}
	// Failed current admission cannot disclose an earlier native command ID,
	// including one carried by an authorization dependency's error chain.
	return sso.ErrUnavailable
}

func (s *ProviderService) providerEnableBrowserIntent(r ProviderEnableBrowserRequest) (identity.RequestIntent, error) {
	return s.providerEnableBrowserIntentForProtocol(r, providerProtocolOIDC)
}

func (s *ProviderService) providerEnableBrowserIntentForProtocol(r ProviderEnableBrowserRequest, protocol string) (identity.RequestIntent, error) {
	transportProfile := "original-cookie-static-oidc-enable-v1"
	if protocol == providerProtocolOAuth2 {
		transportProfile = "original-cookie-static-oauth2-enable-v1"
	}
	if protocol == providerProtocolSAML {
		transportProfile = "original-cookie-static-saml-enable-v1"
	}
	profile := s.config.Profile
	// Admission profiles deliberately reject implicit serialization. Bind only
	// the explicit trusted profile identity; session epochs remain fresh fences,
	// not semantic intent that would replace the original command on retry.
	frame, err := json.Marshal(struct {
		GlobalAuthorityID, PolicyNamespace, Audience, AuthenticationMethod string
		CredentialKind                                                     identity.CredentialKind
		CredentialOwner                                                    string
	}{profile.GlobalAuthorityID, profile.PolicyNamespace, profile.Audience, profile.AuthenticationMethod, profile.CredentialKind, profile.CredentialOwner})
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	digest := sha256.Sum256(frame)
	fields := []identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.updateOrganization}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.ProviderID}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: strconv.FormatUint(r.ExpectedVersion, 10)}},
		{Name: "domain", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Domain}},
		{Name: "transport-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: transportProfile}},
		{Name: "admission-profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.PolicyID}},
		{Name: "policy-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: strconv.FormatUint(s.config.PolicyVersion, 10)}},
	}
	if protocol == providerProtocolSAML {
		fields = append(fields, identity.FeatureField{Name: "saml-origin", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.samlOrigin}})
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	return intent, nil
}

func (p *ProviderContributor) observeProviderEnableBrowserReadiness(ctx context.Context) error {
	if p.browserEnable == nil {
		return nil
	}
	s, r := p.service, *p.browserEnable
	proof, err := s.config.Organizations.ResolveDomainProof(ctx, s.authentication.TenantID, r.Domain)
	if err != nil {
		return providerError(ctx, err)
	}
	if proof.TenantID != s.authentication.TenantID || string(proof.OrganizationID) != s.updateOrganization || proof.Domain != r.Domain {
		return sso.ErrForbidden
	}
	protocol := p.request.providerProtocol()
	current, err := s.observeEnablePredecessor(ctx, r.ProviderID, protocol, r.ExpectedVersion, p.admission.verified)
	defer clear(current.configuration)
	if err != nil {
		return err
	}
	credential, err := p.newProviderEnableBrowserCheckpoint(current)
	if err != nil {
		return sso.ErrForbidden
	}
	binding, _ := credential.Bindings()
	if protocol == providerProtocolSAML && !s.config.Clock.Now().Before(binding.ExpiresAt) {
		return sso.ErrForbidden
	}
	request := sso.ProviderEnableRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proof), ProofVersion: proof.ProofVersion}, CredentialCheckpoint: credential, IdempotencyKey: r.Key}
	if request.Validate() != nil {
		return sso.ErrForbidden
	}
	p.enable.request, p.enable.credential, p.enable.proof = request, binding, proof
	return nil
}

func (p *ProviderContributor) newProviderEnableBrowserCheckpoint(current providerEnablePredecessor) (sso.CredentialCheckpoint, error) {
	s, r := p.service, *p.browserEnable
	protocol := p.request.providerProtocol()
	cutoff := p.admission.until
	if protocol == providerProtocolSAML && current.signerExpiresAt.Before(cutoff) {
		cutoff = current.signerExpiresAt
	}
	observed, expires := p.admission.credentialCheckpointWindow(cutoff)
	return providerEnableBrowserCredentialCheckpoint(protocol, sso.CredentialCheckpointBinding{
		TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization), ProviderID: r.ProviderID,
		ProviderVersion: r.ExpectedVersion, Generation: current.credentialGeneration, ObservedAt: observed, ExpiresAt: expires,
	})
}

type storedProviderEnableBrowserBinding struct {
	Binding    providerStoredBinding
	Credential sso.CredentialCheckpointBinding
	Proof      organization.DomainProof
}

func providerEnableBrowserCredentialCheckpoint(protocol string, binding sso.CredentialCheckpointBinding) (sso.CredentialCheckpoint, error) {
	if protocol == providerProtocolOAuth2 {
		return sso.NewOAuth2CredentialCheckpoint(binding)
	}
	if protocol == providerProtocolSAML {
		return sso.NewSAMLCredentialCheckpoint(binding)
	}
	return sso.NewCredentialCheckpoint(binding)
}

func (p *ProviderContributor) restoreProviderEnableBrowserBinding(plain []byte) (identity.CommandBinding, error) {
	var saved storedProviderEnableBrowserBinding
	if json.Unmarshal(plain, &saved) != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	canonical, err := json.Marshal(saved)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, plain) {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	r, s := *p.browserEnable, p.service
	credential, err := providerEnableBrowserCredentialCheckpoint(p.request.providerProtocol(), saved.Credential)
	if err != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	request := sso.ProviderEnableRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(saved.Proof), ProofVersion: saved.Proof.ProofVersion}, CredentialCheckpoint: credential, IdempotencyKey: r.Key}
	if request.Validate() != nil || saved.Proof.Domain != r.Domain || saved.Credential.TenantID != s.authentication.TenantID || string(saved.Credential.OrganizationID) != s.updateOrganization {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	// The enclosing prepared-key envelope authenticates original custody. Shape
	// restoration must not consult today's proof/credential or renew either time.
	p.enable.request, p.enable.credential, p.enable.proof = request, saved.Credential, saved.Proof
	return identity.CommandBinding(saved.Binding), nil
}
