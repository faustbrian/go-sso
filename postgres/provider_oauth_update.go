package postgres

import (
	"encoding/json"
	"math"

	"github.com/faustbrian/go-sso"
)

func updatedOAuthProviderConfiguration(plain []byte, endpoints sso.StaticOAuth2ProviderConfiguration, mapping sso.AttributeMappingSpec, mappingVersion uint64, pending int) ([]byte, error) {
	if _, err := readProviderConfigurationDomains(providerProtocolOAuth2, plain, mappingVersion, pending); err != nil {
		return nil, err
	}
	var current providerOAuthConfiguration
	if json.Unmarshal(plain, &current) != nil || validateProviderOAuth2LoginConfiguration(current) != nil {
		return nil, sso.ErrUnavailable
	}
	if current.Mapping.SubjectClaim != mapping.SubjectClaim || current.Mapping.Version == math.MaxUint64 || mapping.Version != current.Mapping.Version+1 {
		return nil, sso.ErrInvalidInput
	}
	// Generic update cannot replace the registered issuer or identity-proof
	// policy. Revalidate mapping against that retained policy, just as static
	// OAuth registration and login do, before sealing the successor.
	current.AuthorizationEndpoint = endpoints.AuthorizationEndpoint.String()
	current.TokenEndpoint = endpoints.TokenEndpoint.String()
	current.IdentityEndpoint = endpoints.IdentityEndpoint.String()
	current.RevocationEndpoint = endpoints.RevocationEndpoint.String()
	current.Mapping = mapping
	if validateProviderOAuth2LoginConfiguration(current) != nil {
		return nil, sso.ErrInvalidInput
	}
	configuration, err := json.Marshal(current)
	if err != nil || len(configuration) > providerConfigurationMaximumBytes {
		clear(configuration)
		return nil, sso.ErrInvalidInput
	}
	return configuration, nil
}
