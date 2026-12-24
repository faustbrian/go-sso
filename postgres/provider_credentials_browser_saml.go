package postgres

import (
	"context"
	"fmt"

	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderCredentialsSAMLBrowserConfig selects current matching cookie/CSRF
// custody and fresh credentials-only authority for disabled static SAML SP
// signing rotation, including every retry.
// TrustedOrigin is the deployment-owned fixed HTTPS SP origin, never an
// administrator input. The validators are the SAML module's existing local
// registration and SP signing credential validators. Dependencies are borrowed
// and must support concurrent calls throughout the original recovery lifetime.
type ProviderCredentialsSAMLBrowserConfig struct {
	Browser                    ProviderCredentialsBrowserConfig
	TrustedOrigin              string
	RegistrationValidator      sso.SAMLRegistrationValidator
	SigningCredentialValidator sso.SAMLSigningCredentialValidator
}

func (ProviderCredentialsSAMLBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderCredentialsSAMLBrowserConfig(redacted)"))
}
func (ProviderCredentialsSAMLBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsSAMLBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderCredentialsSAMLBrowserService selects only native disabled static SAML
// SP signing credential rotation. Every invocation, including exact recovery,
// requires a current matching cookie/CSRF pair and fresh org:sso-credentials
// authority. Retries retain the same actor, key and intent but need not reuse the
// initiating browser session. Recovery returns only the historical redacted
// result; it cannot activate a provider or reveal signing material. The service
// is immutable and safe for concurrent use; borrowed pool, session, envelope and
// authorization dependencies must outlive recovery.
type ProviderCredentialsSAMLBrowserService struct{ credentials *ProviderCredentialsService }

func (ProviderCredentialsSAMLBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderCredentialsSAMLBrowserService(redacted)"))
}
func (ProviderCredentialsSAMLBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsSAMLBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderCredentialsSAMLBrowserService performs local composition only,
// reusing the original browser credential owner and explicit SAML registration
// and signing-validator selections. Apply the existing credential, browser and
// SAML protocol migrations and select protocol-aware registry consumers first.
// The provider must already be registered with this exact fixed SP origin.
// No constructor performs I/O or creates credentials, commands, routes, domain
// proofs or activation; existing OIDC, OAuth2 and bearer services are unchanged.
func NewProviderCredentialsSAMLBrowserService(pool *database.Pool, config ProviderServiceConfig, browser ProviderCredentialsSAMLBrowserConfig) (*ProviderCredentialsSAMLBrowserService, error) {
	original, err := NewProviderCredentialsBrowserService(pool, config, browser.Browser)
	if err != nil {
		return nil, err
	}
	provider, err := original.credentials.base.WithSAMLRegistration(browser.TrustedOrigin, browser.RegistrationValidator)
	if err != nil {
		return nil, err
	}
	provider, err = provider.WithSAMLSigningCredentialValidator(browser.SigningCredentialValidator)
	if err != nil {
		return nil, err
	}
	original.credentials.base = provider
	return &ProviderCredentialsSAMLBrowserService{credentials: original.credentials}, nil
}

// ProviderCredentialsRotate executes or recovers one exact original keyed SAML
// SP signing rotation through the existing native prepared-key owner. Preserve
// every request field and Key across retries, including the original encrypted
// reference; callers cannot select a command or renew its lifetime. Each retry
// requires current matching cookie/CSRF custody and fresh scoped credentials
// authority for the same actor, key and intent, without requiring the initiating
// browser session. Native disabled-provider/version, overlap and exclusive
// certificate-expiry fences are unchanged. Exact recovery returns only the
// historical redacted result. Unknown outcomes require the same request and key.
// This performs no provider I/O, changes no IdP pins, activates no provider and
// returns no plaintext signing material or secret handle.
func (s *ProviderCredentialsSAMLBrowserService) ProviderCredentialsRotate(ctx context.Context, r ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	out, err := s.providerCredentialsRotateNative(ctx, r)
	return out, sso.ProviderCredentialsRotateV1Error(err)
}

// providerCredentialsRotateNative is ProviderCredentialsRotate before its error is mapped onto the v1 variant.
func (s *ProviderCredentialsSAMLBrowserService) providerCredentialsRotateNative(ctx context.Context, r ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	if s == nil || s.credentials == nil {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrInvalidInput
	}
	binding := r.CredentialReference.Context()
	if binding.Protocol != providerProtocolSAML || binding.Purpose != sso.SAMLSigningCredentialPurpose {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrInvalidInput
	}
	return s.credentials.rotate(ctx, sso.ProviderCredentialsRotateRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, CredentialReference: r.CredentialReference, OverlapPolicy: r.OverlapPolicy}, r.Key)
}
