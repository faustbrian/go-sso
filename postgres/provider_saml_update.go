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
