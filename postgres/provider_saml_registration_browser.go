package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderSAMLRegistrationBrowserRequest selects only explicit immutable IdP
// configuration, canonical pending domains and a mapping. No command, organization,
// SP origin/ACS, metadata URL, credential or activation selector is accepted.
// Preserve all fields and Key across retries. Domains are borrowed until return;
// callers must not mutate them while the operation runs.
type ProviderSAMLRegistrationBrowserRequest struct {
	Configuration sso.SAMLConfiguration
	// IDPMetadata is a submitted IdP metadata document (1..1 MiB) used instead
	// of Configuration; exactly one of the two is set.
	IDPMetadata []byte
	Domains     []string
	Mapping     sso.AttributeMapping
	Key         identity.IdempotencyKey
}

func (ProviderSAMLRegistrationBrowserRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderSAMLRegistrationBrowserRequest(redacted)"))
}
func (ProviderSAMLRegistrationBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderSAMLRegistrationBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderSAMLRegistrationBrowserService selects disabled static SAML
// registration in one configured tenant/organization. Every invocation requires
// original current cookie/CSRF custody and fresh native org:sso-write authority,
// including historical recovery. It is immutable and safe for concurrent calls
// when its borrowed dependencies are; they must outlive the service.
type ProviderSAMLRegistrationBrowserService struct {
	browser *ProviderRegistrationBrowserService
}

func (ProviderSAMLRegistrationBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderSAMLRegistrationBrowserService(redacted)"))
}
func (ProviderSAMLRegistrationBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderSAMLRegistrationBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderSAMLRegistrationBrowserService performs local composition only.
// trustedOrigin and validate are trusted deployment selection, never browser
// input. The actual optional SAML module's ValidateRegistration implements this
// mandatory synchronous local validator port. Install the original registration,
// session CSRF and all protocol migrations required by WithSAMLRegistration first.
// Existing browser custody/admission and native SAML operation/configuration
// owners are reused; no HTTP route, remote metadata or sign-in is selected.
func NewProviderSAMLRegistrationBrowserService(pool *database.Pool, config ProviderServiceConfig, browser ProviderRegistrationBrowserConfig, trustedOrigin string, validate sso.SAMLRegistrationValidator) (*ProviderSAMLRegistrationBrowserService, error) {
	original, err := NewProviderRegistrationBrowserService(pool, config, browser)
	if err != nil {
		return nil, err
	}
	provider, err := original.provider.WithSAMLRegistration(trustedOrigin, validate)
	if err != nil {
		return nil, err
	}
	original.provider = provider
	return &ProviderSAMLRegistrationBrowserService{browser: original}, nil
}

func (r ProviderSAMLRegistrationBrowserRequest) configurationRequest() sso.ProviderRegisterSamlRequest {
	return sso.ProviderRegisterSamlRequest{Configuration: r.Configuration, IDPMetadata: r.IDPMetadata, Domains: r.Domains, Mapping: r.Mapping}
}

// ProviderRegisterSaml executes or recovers one original keyed static SAML
// configuration through the existing prepared-key coordinator. Only native
// preparation allocates command/provider identity; exact retries cannot repeat
// successful effects or change the retained origin, IdP configuration or domains.
// The selected local SAML validator runs only after current browser admission,
// outside transactions. No remote metadata or protocol request is fetched.
//
// Success returns historical disabled v1 Provider/count/receipt after current
// disclosure authorization, not signer-backed SP metadata, verified domains,
// credentials or login authority. Unknown/pending outcomes retain original native
// correlation without a provider projection; reconcile with the same key.
func (s *ProviderSAMLRegistrationBrowserService) ProviderRegisterSaml(ctx context.Context, r ProviderSAMLRegistrationBrowserRequest) (sso.ProviderRegisterSamlResult, error) {
	out, err := s.providerRegisterSamlNative(ctx, r)
	return out, sso.ProviderRegisterSamlV1Error(err)
}

// providerRegisterSamlNative is ProviderRegisterSaml before its error is mapped onto the v1 variant.
func (s *ProviderSAMLRegistrationBrowserService) providerRegisterSamlNative(ctx context.Context, r ProviderSAMLRegistrationBrowserRequest) (sso.ProviderRegisterSamlResult, error) {
	if s == nil || s.browser == nil || s.browser.provider == nil || ctx == nil ||
		r.Key == (identity.IdempotencyKey{}) || r.configurationRequest().ValidateConfiguration() != nil {
		return sso.ProviderRegisterSamlResult{}, sso.ErrInvalidInput
	}
	provider := s.browser.provider
	ctx, cancel := context.WithTimeout(ctx, provider.config.MaximumDuration)
	defer cancel()
	admission, err := s.browser.admit(ctx)
	if err != nil {
		return sso.ProviderRegisterSamlResult{}, err
	}
	spec, pin, err := provider.samlRegistrationIdP(ctx, r.configurationRequest())
	if err != nil {
		return sso.ProviderRegisterSamlResult{}, err
	}
	// Like direct native SAML registration, lend a different detached projection
	// to the validator so its borrowed slices cannot alter persisted IdP input.
	validation := spec
	validation.SigningCertificates = make([][]byte, len(spec.SigningCertificates))
	for i, certificate := range spec.SigningCertificates {
		validation.SigningCertificates[i] = append([]byte(nil), certificate...)
	}
	validationErr := provider.samlValidator(ctx, validation.EntityID, validation.RedirectEndpoint, validation.SigningCertificates)
	if err := ctx.Err(); err != nil {
		return sso.ProviderRegisterSamlResult{}, err
	}
	if validationErr != nil {
		return sso.ProviderRegisterSamlResult{}, sso.ErrInvalidInput
	}
	mapping, _ := r.Mapping.Spec()
	domains := slices.Clone(r.Domains)
	configuration, err := json.Marshal(providerSAMLConfiguration{IdP: spec, Origin: provider.samlOrigin, Mapping: mapping, Domains: domains, MetadataSHA256: pin})
	defer clear(configuration)
	if err != nil || len(configuration) > providerConfigurationMaximumBytes {
		return sso.ProviderRegisterSamlResult{}, sso.ErrInvalidInput
	}
	intent, err := provider.providerSAMLRegistrationBrowserIntent(configuration)
	if err != nil {
		return sso.ProviderRegisterSamlResult{}, err
	}
	contributor := &ProviderContributor{
		service: provider, browserRegistration: s.browser, admission: admission, intent: intent, configuration: configuration,
		request: providerCommandInput{OrganizationID: provider.updateOrganization, Issuer: spec.EntityID, Domains: domains, Mapping: r.Mapping, protocol: providerProtocolSAML},
	}
	out, err := provider.executeProviderRegistration(ctx, contributor, r.Key)
	return sso.ProviderRegisterSamlResult(out), err
}

func (s *ProviderService) providerSAMLRegistrationBrowserIntent(configuration []byte) (identity.RequestIntent, error) {
	digest := sha256.Sum256(configuration)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.updateOrganization}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.PolicyID}},
		{Name: "transport-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-cookie-static-saml-registration-v1"}},
	})
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	return intent, nil
}
