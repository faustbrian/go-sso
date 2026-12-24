package postgres

import (
	"context"
	"fmt"
	"slices"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderDisableBrowserConfig selects the original browser cookie and trusted
// organization. Cookie is never bearer transport; the transport must reject
// mixed credentials and enforce the exact Origin. CSRFKeys selects 1..4 distinct
// eligible keys. Authority owns current fresh org:sso-write disable approval.
// All dependencies remain caller-owned and must support concurrent calls.
type ProviderDisableBrowserConfig struct {
	TenantID                identity.TenantID
	Network, OrganizationID string
	Cookie                  authentication.BearerCredential
	CSRF                    session.CSRFToken
	CSRFKeys                []session.CSRFKey
	Authority               ProviderDisableAuthorization
}

func (ProviderDisableBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderDisableBrowserConfig(redacted)"))
}
func (ProviderDisableBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDisableBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderDisableBrowserService exposes only native static OIDC/OAuth2/SAML
// disablement. Every invocation, including recovery, reauthenticates original
// cookie/CSRF custody and current fresh organization authority. It performs no
// provider network I/O and exposes no delete, enable, policy or credential
// lifecycle operations. The service is safe for concurrent calls.
type ProviderDisableBrowserService struct{ provider *ProviderService }

func (ProviderDisableBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderDisableBrowserService(redacted)"))
}
func (ProviderDisableBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDisableBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderDisableBrowserService performs only local selection and validation.
// Install the existing provider protocol, login transaction, session CSRF,
// authority, prepared-request, audit and outbox migrations first. The native
// disable owner selects this pool's primary organization reader; Work rechecks
// original session and organization authority. The pool, session owner, envelope
// and authorization owner must outlive the service.
func NewProviderDisableBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderDisableBrowserConfig) (*ProviderDisableBrowserService, error) {
	if b.Authority == nil || len(b.CSRFKeys) < 1 || len(b.CSRFKeys) > 4 {
		return nil, sso.ErrInvalidInput
	}
	keys := slices.Clone(b.CSRFKeys)
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, sso.ErrInvalidInput
		}
		for _, previous := range keys[:i] {
			if previous.Version() == key.Version() {
				return nil, sso.ErrInvalidInput
			}
		}
	}
	provider, err := NewProviderService(pool, c, organization.Authentication{TenantID: b.TenantID, Bearer: b.Cookie}, b.Network)
	if err != nil {
		return nil, err
	}
	provider, err = provider.ForOrganization(b.OrganizationID)
	if err != nil {
		return nil, err
	}
	provider, err = provider.WithProviderDisableAuthorization(b.Authority)
	if err != nil {
		return nil, err
	}
	provider.directoryBrowser = &directoryBrowserSession{token: b.CSRF, keys: keys}
	provider.oauthRegistration = true
	return &ProviderDisableBrowserService{provider: provider}, nil
}

// ProviderDisable disables one exact enabled static OIDC version with the
// selected drain/revoke disposition. Preserve the entire original request for
// retries: the native canonical repeat contract has no Idempotency-Key or
// caller-selected command. Recovery returns its original durable count, never
// current login authority, and never starts a fresh attempt after failure.
func (s *ProviderDisableBrowserService) ProviderDisable(ctx context.Context, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	out, err := s.providerDisableNative(ctx, r)
	return out, sso.ProviderDisableV1Error(err)
}

// providerDisableNative is ProviderDisable before its error is mapped onto the v1 variant.
func (s *ProviderDisableBrowserService) providerDisableNative(ctx context.Context, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderDisableResult{}, sso.ErrInvalidInput
	}
	return s.provider.ProviderDisable(ctx, r)
}

// ProviderDisableOAuth2 selects the existing OAuth2-only native disable and
// exact original canonical recovery. It cannot recover an OIDC command or
// complete active callbacks. Domain proof and installed credentials remain
// intact; native lockout safety and earlier caller deadlines still apply.
func (s *ProviderDisableBrowserService) ProviderDisableOAuth2(ctx context.Context, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	out, err := s.providerDisableOAuth2Native(ctx, r)
	return out, sso.ProviderDisableV1Error(err)
}

// providerDisableOAuth2Native is ProviderDisableOAuth2 before its error is mapped onto the v1 variant.
func (s *ProviderDisableBrowserService) providerDisableOAuth2Native(ctx context.Context, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderDisableResult{}, sso.ErrInvalidInput
	}
	return s.provider.ProviderDisableOAuth2(ctx, r)
}
