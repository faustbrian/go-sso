package postgres

import (
	"context"
	"encoding/json"
	"math"

	"github.com/faustbrian/go-sso"
)

// updatedSAMLProviderConfiguration replaces only the IdP Redirect endpoint and
// mapping of the authenticated stored SAML configuration. The entity ID, pinned
// IdP certificates, SP origin and domains are retained, and the successor is
// revalidated by the composition's local SAML validator before sealing.
func (s *ProviderService) updatedSAMLProviderConfiguration(ctx context.Context, plain []byte, endpoint sso.StaticSAMLProviderConfiguration, mapping sso.AttributeMappingSpec, mappingVersion uint64, pending int) ([]byte, error) {
	current, err := s.readProviderSAMLConfiguration(plain, mappingVersion, pending)
	if err != nil {
		return nil, err
	}
	if current.Mapping.SubjectClaim != mapping.SubjectClaim || current.Mapping.Version == math.MaxUint64 || mapping.Version != current.Mapping.Version+1 {
		return nil, sso.ErrInvalidInput
	}
	if current.IdP.RedirectEndpoint != endpoint.RedirectEndpoint {
		// The IdP fields no longer equal the imported document.
		current.MetadataSHA256 = ""
	}
	current.IdP.RedirectEndpoint = endpoint.RedirectEndpoint
	current.Mapping = mapping
	if _, err := sso.NewSAMLConfiguration(current.IdP); err != nil {
		return nil, sso.ErrInvalidInput
	}
	if err := s.samlValidator(ctx, current.IdP.EntityID, current.IdP.RedirectEndpoint, current.IdP.SigningCertificates); err != nil {
		return nil, providerError(ctx, err)
	}
	configuration, err := json.Marshal(current)
	if err != nil || len(configuration) > providerConfigurationMaximumBytes {
		clear(configuration)
		return nil, sso.ErrInvalidInput
	}
	return configuration, nil
}

// WithSAMLRegistration returns a copy of the original-browser update service
// that also accepts the static SAML update profile for providers registered
// under trustedOrigin. Cookie/CSRF custody, org:sso-write authority and exact
// key recovery are unchanged; validate is the composition's local SAML
// registration validator, run on every successor before sealing, and the
// place to enforce deployment policy such as an endpoint host allowlist.
// Selection performs no I/O. The original service keeps refusing SAML.
func (s *ProviderUpdateBrowserService) WithSAMLRegistration(trustedOrigin string, validate sso.SAMLRegistrationValidator) (*ProviderUpdateBrowserService, error) {
	if s == nil || s.provider == nil {
		return nil, sso.ErrInvalidInput
	}
	provider, err := s.provider.WithSAMLRegistration(trustedOrigin, validate)
	if err != nil {
		return nil, err
	}
	return &ProviderUpdateBrowserService{provider: provider}, nil
}
