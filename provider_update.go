package sso

import (
	"fmt"
	"net/url"

	identity "github.com/faustbrian/go-identity"
)

// TypedProviderConfiguration is a closed, non-secret configuration profile.
// The selected profile contains only explicit static OIDC or OAuth2 metadata. It cannot
// carry credentials, discovery requests, enablement or routing policy. The zero
// value is invalid; constructing it grants no provider or organization authority.
type TypedProviderConfiguration struct {
	metadata OIDCStaticMetadata
	oauth2   StaticOAuth2ProviderConfiguration
}

// StaticOAuth2ProviderConfiguration selects only non-secret endpoints. The
// issuer, identity-proof policy, subject and pending domains remain owned by
// the registered provider. Endpoints follow the closed static registration
// profile; the optional revocation endpoint may be zero. No network I/O occurs.
type StaticOAuth2ProviderConfiguration struct {
	AuthorizationEndpoint url.URL
	TokenEndpoint         url.URL
	IdentityEndpoint      url.URL
	RevocationEndpoint    url.URL
}

// NewStaticOAuth2ProviderConfiguration validates explicit static endpoints
// without authenticating a provider, changing credentials or selecting a route.
func NewStaticOAuth2ProviderConfiguration(configuration StaticOAuth2ProviderConfiguration) (TypedProviderConfiguration, error) {
	for _, endpoint := range [...]url.URL{configuration.AuthorizationEndpoint, configuration.TokenEndpoint, configuration.IdentityEndpoint} {
		if !validOAuthRegistrationEndpoint(endpoint) {
			return TypedProviderConfiguration{}, ErrInvalidInput
		}
	}
	if oauthRegistrationSameEndpoint(configuration.IdentityEndpoint, configuration.TokenEndpoint) ||
		oauthRegistrationSameEndpoint(configuration.IdentityEndpoint, configuration.AuthorizationEndpoint) ||
		configuration.RevocationEndpoint != (url.URL{}) && !validOAuthRegistrationEndpoint(configuration.RevocationEndpoint) {
		return TypedProviderConfiguration{}, ErrInvalidInput
	}
	return TypedProviderConfiguration{oauth2: configuration}, nil
}

// StaticOAuth2 explicitly projects the selected endpoints for trusted
// composition or encrypted persistence. Zero and OIDC profiles are rejected.
func (c TypedProviderConfiguration) StaticOAuth2() (StaticOAuth2ProviderConfiguration, error) {
	if _, err := NewStaticOAuth2ProviderConfiguration(c.oauth2); err != nil {
		return StaticOAuth2ProviderConfiguration{}, err
	}
	return c.oauth2, nil
}

// NewStaticOIDCProviderConfiguration selects validated static metadata without
// network I/O. Updates preserve the existing issuer and pending domain identity.
func NewStaticOIDCProviderConfiguration(metadata OIDCStaticMetadata) (TypedProviderConfiguration, error) {
	if _, err := metadata.Spec(); err != nil {
		return TypedProviderConfiguration{}, ErrInvalidInput
	}
	return TypedProviderConfiguration{metadata: metadata}, nil
}

// StaticOIDC explicitly projects the selected metadata for trusted composition
// or encrypted persistence. A zero value returns ErrInvalidInput.
func (c TypedProviderConfiguration) StaticOIDC() (OIDCStaticMetadata, error) {
	if _, err := c.metadata.Spec(); err != nil {
		return OIDCStaticMetadata{}, ErrInvalidInput
	}
	return c.metadata, nil
}

func (TypedProviderConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.TypedProviderConfiguration(redacted)"))
}
func (TypedProviderConfiguration) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (TypedProviderConfiguration) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// ProviderUpdateRequest replaces selected non-secret static OIDC/OAuth2 endpoints and
// a complete mapping on a disabled provider. ExpectedVersion must match current
// state. Mapping.Version must be its immediate successor and SubjectClaim stays
// unchanged. The organization selector is bound separately to the service before
// invocation and checked against current native organization authority; ProviderID
// never establishes ownership. Preserve every field and the original key on retry.
type ProviderUpdateRequest struct {
	CommandID       identity.CommandID
	ProviderID      string
	ExpectedVersion uint64
	Configuration   TypedProviderConfiguration
	Mapping         AttributeMapping
	IdempotencyKey  identity.IdempotencyKey
}

// ProviderUpdateResult returns the original successor's detached safe metadata
// and native completion. Unknown completion never returns provider metadata.
type ProviderUpdateResult struct {
	Provider   Provider
	Completion Completion
}
