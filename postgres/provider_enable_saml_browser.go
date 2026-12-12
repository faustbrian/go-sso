package postgres

import (
	"fmt"

	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderEnableSAMLBrowserConfig selects only static SAML enablement through
// the original cookie, CSRF and fresh org:sso-write authority. TrustedOrigin is
// the deployment-owned fixed HTTPS SP origin, never an administrator input.
// RegistrationValidator and SigningCredentialValidator are the existing SAML
// module's local validators. DisableAuthority selects the mandatory existing
// disable owner; it does not grant enablement consent. Dependencies are borrowed
// and must support concurrent calls. No signer, route or login is issued.
type ProviderEnableSAMLBrowserConfig struct {
	Browser                    ProviderEnableBrowserConfig
	DisableAuthority           ProviderDisableAuthorization
	TrustedOrigin              string
	RegistrationValidator      sso.SAMLRegistrationValidator
	SigningCredentialValidator sso.SAMLSigningCredentialValidator
}

func (ProviderEnableSAMLBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderEnableSAMLBrowserConfig(redacted)"))
}
func (ProviderEnableSAMLBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderEnableSAMLBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderEnableSAMLBrowserService performs local composition only. Apply
// the existing SAML registry, credential, enablement, disable, organization
// proof, session CSRF, authority, prepared-request, audit and outbox migrations
// and select protocol-aware registry consumers first. The exact disabled SAML
// predecessor must already have an installed signing bundle and verified domain.
// Registration alone cannot enable it. Original checkpoint deadlines survive
// exact retries without renewal. The selected pool and all dependencies must
// outlive the returned concurrent-safe service; no provider network I/O occurs.
func NewProviderEnableSAMLBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderEnableSAMLBrowserConfig) (*ProviderEnableBrowserService, error) {
	service, err := NewProviderEnableBrowserService(pool, c, b.Browser)
	if err != nil {
		return nil, err
	}
	provider, err := service.provider.WithSAMLRegistration(b.TrustedOrigin, b.RegistrationValidator)
	if err != nil {
		return nil, err
	}
	provider, err = provider.WithSAMLSigningCredentialValidator(b.SigningCredentialValidator)
	if err != nil {
		return nil, err
	}
	provider, err = provider.WithProviderDisableAuthorization(b.DisableAuthority)
	if err != nil {
		return nil, err
	}
	return &ProviderEnableBrowserService{provider: provider, protocol: providerProtocolSAML}, nil
}
