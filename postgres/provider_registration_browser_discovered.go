package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderRegistrationMetadataResolver is the trusted deployment-approved exact
// issuer/source resolver. The optional oidc.RegistrationMetadataFetcher implements
// it without making the protocol leaf a mandatory dependency. Implementations
// must enforce their configured exact pairing, bounded HTTPS public-only egress,
// no redirects/proxy/credentials, exact issuer and complete validated metadata.
// Calls are synchronous, cancellable and concurrency-safe, outside SQL/locks.
// It supplies configuration only, not authentication or registration authority.
type ProviderRegistrationMetadataResolver interface {
	ResolveOIDCRegistrationMetadata(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error)
}

// ProviderRegistrationDiscoveredBrowserRequest selects original configured
// issuer/source, canonical distinct domains and mapping. Preserve all fields and
// Key across retries. The native coordinator alone selects command/provider IDs.
// Discovery results are not initiating intent and are never fetched on replay.
// Input slices are borrowed until return. No credential/enablement is selected.
type ProviderRegistrationDiscoveredBrowserRequest struct {
	Issuer       string
	DiscoveryURL url.URL
	Domains      []string
	Mapping      sso.AttributeMapping
	Key          identity.IdempotencyKey
}

func (ProviderRegistrationDiscoveredBrowserRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderRegistrationDiscoveredBrowserRequest(redacted)"))
}
func (ProviderRegistrationDiscoveredBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRegistrationDiscoveredBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderRegistrationDiscoveredBrowserService explicitly selects discovered
// disabled OIDC v1 registration. Original cookie/CSRF/fresh organization authority
// is required on every call, including replay. It borrows concurrency-safe native
// dependencies and the configured resolver, which must outlive the service.
// The service is immutable; invocation-local encrypted custody belongs to the
// existing prepared request-key/journal owners, never a second replay store.
type ProviderRegistrationDiscoveredBrowserService struct {
	browser  *ProviderRegistrationBrowserService
	resolver ProviderRegistrationMetadataResolver
}

func (ProviderRegistrationDiscoveredBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderRegistrationDiscoveredBrowserService(redacted)"))
}
func (ProviderRegistrationDiscoveredBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRegistrationDiscoveredBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderRegistrationDiscoveredBrowserService performs local composition
// only. Install the same migrations required by static browser registration.
// resolver must be trusted deployment composition, not a request-selected client
// or callback. A nil/typed-nil resolver is invalid. No I/O occurs at construction.
func NewProviderRegistrationDiscoveredBrowserService(pool *database.Pool, config ProviderServiceConfig, browser ProviderRegistrationBrowserConfig, resolver ProviderRegistrationMetadataResolver) (*ProviderRegistrationDiscoveredBrowserService, error) {
	if resolver == nil {
		return nil, sso.ErrInvalidInput
	}
	switch value := reflect.ValueOf(resolver); value.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan, reflect.Interface:
		if value.IsNil() {
			return nil, sso.ErrInvalidInput
		}
	}
	selected, err := NewProviderRegistrationBrowserService(pool, config, browser)
	if err != nil {
		return nil, err
	}
	return &ProviderRegistrationDiscoveredBrowserService{browser: selected, resolver: resolver}, nil
}

// ProviderRegisterOidc admits original browser authority before resolving a
// missing key. Only native missing-key preparation calls the approved resolver,
// outside transactions/locks; the resolved immutable configuration is encrypted
// in that existing request-key custody before journal execution. Exact retries
// recover it and never fetch again, reselect a document, or repeat effects.
// Concurrent missing-key candidates may resolve discarded candidates under the
// existing coordinator contract; only its retained winner can execute.
//
// Success is historical disabled v1 metadata and pending verification requirements,
// never credentials, domain proof or login authority. Current authority is checked
// again before disclosure. Unknown/pending outcomes retain the original key and
// command; do not retry under a new key. Resolver failures are sanitized and retain
// no new native effects. Static registration intents and stored frames are unchanged.
func (s *ProviderRegistrationDiscoveredBrowserService) ProviderRegisterOidc(ctx context.Context, request ProviderRegistrationDiscoveredBrowserRequest) (sso.ProviderRegisterOidcResult, error) {
	out, err := s.providerRegisterOidcNative(ctx, request)
	return out, sso.ProviderRegisterOidcV1Error(err)
}

// providerRegisterOidcNative is ProviderRegisterOidc before its error is mapped onto the v1 variant.
func (s *ProviderRegistrationDiscoveredBrowserService) providerRegisterOidcNative(ctx context.Context, request ProviderRegistrationDiscoveredBrowserRequest) (sso.ProviderRegisterOidcResult, error) {
	if s == nil || s.browser == nil || s.browser.provider == nil || s.resolver == nil || ctx == nil ||
		request.Key == (identity.IdempotencyKey{}) || validateProviderRegistrationDiscoveredShape(s.browser.provider.updateOrganization, request) != nil {
		return sso.ProviderRegisterOidcResult{}, sso.ErrInvalidInput
	}
	provider := s.browser.provider
	ctx, cancel := context.WithTimeout(ctx, provider.config.MaximumDuration)
	defer cancel()
	admission, err := s.browser.admit(ctx)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	request.Domains = slices.Clone(request.Domains)
	intent, err := provider.providerRegistrationDiscoveredIntent(request)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	discovered := &providerRegistrationDiscovered{resolver: s.resolver, source: request.DiscoveryURL}
	defer func() { clear(discovered.plaintext) }()
	contributor := &ProviderContributor{
		service: provider, browserRegistration: s.browser, discoveredRegistration: discovered,
		request:   providerCommandInput{OrganizationID: provider.updateOrganization, Issuer: request.Issuer, Domains: request.Domains, Mapping: request.Mapping},
		admission: admission, intent: intent,
	}
	out, err := provider.executeProviderRegistration(ctx, contributor, request.Key)
	return sso.ProviderRegisterOidcResult(out), err
}

func validateProviderRegistrationDiscoveredShape(organizationID string, request ProviderRegistrationDiscoveredBrowserRequest) error {
	// This validates issuer/source syntax only; these source locations are not
	// provider endpoints. Only the approved resolver supplies real metadata.
	source := request.DiscoveryURL.String()
	syntax, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{
		Issuer: request.Issuer, AuthorizationEndpoint: source, TokenEndpoint: source, JWKSURI: source,
	})
	if err != nil {
		return sso.ErrInvalidInput
	}
	return validateProviderRegistrationShape(organizationID, request.Issuer, syntax, request.Domains, request.Mapping)
}

func (s *ProviderService) providerRegistrationDiscoveredIntent(request ProviderRegistrationDiscoveredBrowserRequest) (identity.RequestIntent, error) {
	mapping, err := request.Mapping.Spec()
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	selection, err := json.Marshal(struct {
		Issuer, Source string
		Domains        []string
		Mapping        sso.AttributeMappingSpec
	}{request.Issuer, request.DiscoveryURL.String(), request.Domains, mapping})
	defer clear(selection)
	if err != nil || len(selection) > providerConfigurationMaximumBytes {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	digest := sha256.Sum256(selection)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.updateOrganization}},
		{Name: "discovery-selection", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.PolicyID}},
		{Name: "transport-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-cookie-discovered-oidc-registration-v1"}},
	})
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	return intent, nil
}

type providerRegistrationDiscovered struct {
	resolver  ProviderRegistrationMetadataResolver
	source    url.URL
	plaintext []byte // Owns cleanup after journal restoration replaces configuration with ciphertext.
}

type storedProviderDiscoveredRegistrationBinding struct {
	Binding       providerStoredBinding
	Configuration json.RawMessage
}

func (p *ProviderContributor) prepareDiscoveredRegistration(ctx context.Context) error {
	admission, err := p.browserRegistration.admit(ctx)
	if err != nil {
		return err
	}
	p.admission = admission
	metadata, err := p.discoveredRegistration.resolver.ResolveOIDCRegistrationMetadata(ctx, p.request.Issuer, p.discoveredRegistration.source)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return storeError(ctx, err)
	}
	if validateProviderRegistrationShape(p.request.OrganizationID, p.request.Issuer, metadata, p.request.Domains, p.request.Mapping) != nil {
		return sso.ErrUnavailable
	}
	spec, _ := metadata.Spec()
	mapping, _ := p.request.Mapping.Spec()
	configuration, err := json.Marshal(providerConfiguration{Metadata: spec, Mapping: mapping, Domains: p.request.Domains})
	if err != nil || len(configuration) > providerConfigurationMaximumBytes {
		clear(configuration)
		return sso.ErrUnavailable
	}
	p.setDiscoveredRegistrationConfiguration(configuration)
	return nil
}

func (p *ProviderContributor) setDiscoveredRegistrationConfiguration(configuration []byte) {
	clear(p.discoveredRegistration.plaintext)
	p.discoveredRegistration.plaintext = configuration
	p.configuration = configuration
}

func (p *ProviderContributor) restoreDiscoveredRegistrationBinding(plain []byte) (identity.CommandBinding, error) {
	var saved storedProviderDiscoveredRegistrationBinding
	if json.Unmarshal(plain, &saved) != nil || len(saved.Configuration) == 0 || len(saved.Configuration) > providerConfigurationMaximumBytes {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	canonical, _ := json.Marshal(saved)
	defer clear(canonical)
	if !bytes.Equal(canonical, plain) {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	var configuration providerConfiguration
	if json.Unmarshal(saved.Configuration, &configuration) != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	metadata, err := sso.NewOIDCStaticMetadata(configuration.Metadata)
	if err != nil || validateProviderRegistrationShape(p.request.OrganizationID, p.request.Issuer, metadata, configuration.Domains, p.request.Mapping) != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	mapping, _ := p.request.Mapping.Spec()
	if !reflect.DeepEqual(mapping, configuration.Mapping) || !slices.Equal(p.request.Domains, configuration.Domains) {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	encoded, _ := json.Marshal(configuration)
	defer clear(encoded)
	if !bytes.Equal(encoded, saved.Configuration) {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	p.setDiscoveredRegistrationConfiguration(saved.Configuration)
	return identity.CommandBinding(saved.Binding), nil
}
