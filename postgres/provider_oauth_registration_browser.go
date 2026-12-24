package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderOAuthRegistrationBrowserRequest selects the complete static enterprise
// OAuth2 endpoint/identity-proof profile, pending domains and mapping. It accepts
// no command, organization, credential, discovery or activation selector. Preserve
// every field and Key across retries; only native preparation selects the original
// command/provider. Domains are borrowed until return and must not be mutated.
type ProviderOAuthRegistrationBrowserRequest struct {
	AuthorizationEndpoint url.URL
	TokenEndpoint         url.URL
	IdentityEndpoint      url.URL
	RevocationEndpoint    url.URL
	ClientAuthentication  sso.OAuthClientAuthentication
	IdentityProofPolicy   sso.IdentityProofPolicy
	Domains               []string
	Mapping               sso.AttributeMapping
	Key                   identity.IdempotencyKey
}

func (ProviderOAuthRegistrationBrowserRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderOAuthRegistrationBrowserRequest(redacted)"))
}
func (ProviderOAuthRegistrationBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderOAuthRegistrationBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderOAuthRegistrationBrowserService explicitly selects disabled static
// OAuth2 registration in one configured tenant/organization. It requires current
// original cookie/CSRF custody and fresh native org:sso-write authority on every
// invocation, including historical recovery. It is immutable and safe for
// concurrent use; all borrowed dependencies must outlive the service.
type ProviderOAuthRegistrationBrowserService struct {
	browser *ProviderRegistrationBrowserService
}

func (ProviderOAuthRegistrationBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderOAuthRegistrationBrowserService(redacted)"))
}
func (ProviderOAuthRegistrationBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderOAuthRegistrationBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderOAuthRegistrationBrowserService performs local composition only.
// Install the existing registration, original-session CSRF and both provider
// protocol migrations first, as required by ProviderService.WithOAuthRegistration.
// The existing browser owner supplies shared admission/disclosure only; OAuth2
// uses its genuine operation, identity-proof validation and configuration codec.
// No OIDC registration, HTTP route, credential or sign-in operation is exposed.
func NewProviderOAuthRegistrationBrowserService(pool *database.Pool, config ProviderServiceConfig, browser ProviderRegistrationBrowserConfig) (*ProviderOAuthRegistrationBrowserService, error) {
	original, err := NewProviderRegistrationBrowserService(pool, config, browser)
	if err != nil {
		return nil, err
	}
	provider, err := original.provider.WithOAuthRegistration()
	if err != nil {
		return nil, err
	}
	original.provider = provider
	return &ProviderOAuthRegistrationBrowserService{browser: original}, nil
}

func (r ProviderOAuthRegistrationBrowserRequest) configurationRequest() sso.ProviderRegisterOauthRequest {
	return sso.ProviderRegisterOauthRequest{
		AuthorizationEndpoint: r.AuthorizationEndpoint, TokenEndpoint: r.TokenEndpoint,
		IdentityEndpoint: r.IdentityEndpoint, RevocationEndpoint: r.RevocationEndpoint,
		ClientAuthentication: r.ClientAuthentication,
		IdentityProofPolicy:  r.IdentityProofPolicy, Domains: r.Domains, Mapping: r.Mapping,
	}
}

// ProviderRegisterOauth executes or recovers one original keyed static OAuth2
// configuration. Native prepared-key custody alone allocates the command/provider;
// exact retries do not repeat registration effects. Success returns only original
// disabled v1 metadata, pending domain requirements and committed completion after
// current disclosure authorization. Unknown/pending outcomes retain their exact
// native correlation without a provider projection; reconcile with the same key.
// This performs no endpoint fetching and grants no credentials, domain proof,
// route, activation or local session. Errors disclose no configuration values.
func (s *ProviderOAuthRegistrationBrowserService) ProviderRegisterOauth(ctx context.Context, r ProviderOAuthRegistrationBrowserRequest) (sso.ProviderRegisterOauthResult, error) {
	out, err := s.providerRegisterOauthNative(ctx, r)
	return out, sso.ProviderRegisterOauthV1Error(err)
}

// providerRegisterOauthNative is ProviderRegisterOauth before its error is mapped onto the v1 variant.
func (s *ProviderOAuthRegistrationBrowserService) providerRegisterOauthNative(ctx context.Context, r ProviderOAuthRegistrationBrowserRequest) (sso.ProviderRegisterOauthResult, error) {
	if s == nil || s.browser == nil || s.browser.provider == nil || ctx == nil ||
		r.Key == (identity.IdempotencyKey{}) || r.configurationRequest().ValidateConfiguration() != nil {
		return sso.ProviderRegisterOauthResult{}, sso.ErrInvalidInput
	}
	provider := s.browser.provider
	ctx, cancel := context.WithTimeout(ctx, provider.config.MaximumDuration)
	defer cancel()
	admission, err := s.browser.admit(ctx)
	if err != nil {
		return sso.ProviderRegisterOauthResult{}, err
	}
	proof, _ := r.IdentityProofPolicy.Spec()
	mapping, _ := r.Mapping.Spec()
	domains := slices.Clone(r.Domains)
	configuration, err := json.Marshal(providerOAuthConfiguration{
		AuthorizationEndpoint: r.AuthorizationEndpoint.String(), TokenEndpoint: r.TokenEndpoint.String(),
		IdentityEndpoint: r.IdentityEndpoint.String(), RevocationEndpoint: r.RevocationEndpoint.String(),
		ClientAuthentication: r.ClientAuthentication,
		Proof:                proof, Mapping: mapping, Domains: domains,
	})
	defer clear(configuration)
	if err != nil || len(configuration) > providerConfigurationMaximumBytes {
		return sso.ProviderRegisterOauthResult{}, sso.ErrInvalidInput
	}
	intent, err := provider.providerOAuthRegistrationBrowserIntent(configuration)
	if err != nil {
		return sso.ProviderRegisterOauthResult{}, err
	}
	contributor := &ProviderContributor{
		service: provider, browserRegistration: s.browser, admission: admission, intent: intent, configuration: configuration,
		request: providerCommandInput{OrganizationID: provider.updateOrganization, Issuer: proof.Issuer, Domains: domains, Mapping: r.Mapping, protocol: providerProtocolOAuth2},
	}
	out, err := provider.executeProviderRegistration(ctx, contributor, r.Key)
	return sso.ProviderRegisterOauthResult(out), err
}

func (s *ProviderService) providerOAuthRegistrationBrowserIntent(configuration []byte) (identity.RequestIntent, error) {
	digest := sha256.Sum256(configuration)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.updateOrganization}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.PolicyID}},
		{Name: "transport-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-cookie-static-oauth2-registration-v1"}},
	})
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	return intent, nil
}
