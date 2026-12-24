package postgres

import (
	"context"
	"fmt"

	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderCredentialsOAuth2BrowserService selects only native disabled static
// OAuth2 credential rotation. Every invocation, including exact recovery,
// requires current original cookie/CSRF custody and fresh org:sso-credentials
// authority. Historical results cannot activate a provider or reveal credentials.
// The service is immutable and safe for concurrent use; borrowed pool, session,
// envelope and authorization dependencies must outlive the recovery lifetime.
type ProviderCredentialsOAuth2BrowserService struct{ credentials *ProviderCredentialsService }

func (ProviderCredentialsOAuth2BrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderCredentialsOAuth2BrowserService(redacted)"))
}
func (ProviderCredentialsOAuth2BrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsOAuth2BrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderCredentialsOAuth2BrowserService performs local composition only,
// reusing the original browser credential owner and ProviderService's explicit
// WithOAuthRegistration selection. Install its existing credential, browser and
// both provider protocol migrations first, with all registry consumers supporting
// that profile. No constructor performs I/O or creates credentials, commands,
// routes, domain proofs or activation; the legacy OIDC service is unchanged.
func NewProviderCredentialsOAuth2BrowserService(pool *database.Pool, config ProviderServiceConfig, browser ProviderCredentialsBrowserConfig) (*ProviderCredentialsOAuth2BrowserService, error) {
	original, err := NewProviderCredentialsBrowserService(pool, config, browser)
	if err != nil {
		return nil, err
	}
	provider, err := original.credentials.base.WithOAuthRegistration()
	if err != nil {
		return nil, err
	}
	original.credentials.base = provider
	return &ProviderCredentialsOAuth2BrowserService{credentials: original.credentials}, nil
}

// ProviderCredentialsRotate executes or recovers one exact original keyed OAuth2
// rotation through the existing native prepared-key owner. Preserve every request
// field and Key across retries, including the original encrypted reference; callers
// cannot select a command or renew the reference lifetime. Current original-session,
// operator, disabled-provider/version, envelope key and overlap fences remain native.
// Unknown outcomes require the same request and key. This performs no provider I/O,
// activates no provider and returns no plaintext credential or secret handle.
func (s *ProviderCredentialsOAuth2BrowserService) ProviderCredentialsRotate(ctx context.Context, r ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	out, err := s.providerCredentialsRotateNative(ctx, r)
	return out, sso.ProviderCredentialsRotateV1Error(err)
}

// providerCredentialsRotateNative is ProviderCredentialsRotate before its error is mapped onto the v1 variant.
func (s *ProviderCredentialsOAuth2BrowserService) providerCredentialsRotateNative(ctx context.Context, r ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	if s == nil || s.credentials == nil || r.CredentialReference.Context().Protocol != providerProtocolOAuth2 {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrInvalidInput
	}
	return s.credentials.rotate(ctx, sso.ProviderCredentialsRotateRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, CredentialReference: r.CredentialReference, OverlapPolicy: r.OverlapPolicy}, r.Key)
}
