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

// ProviderDeletionBrowserConfig selects original cookie/CSRF custody and one
// trusted organization. Deletion is the existing native deletion admission
// profile, including its policy owner and complete nine-consumer manifest; it
// grants no cleanup authority. Cookie is never bearer transport: transport
// must reject mixed credentials and enforce exact Origin. CSRFKeys selects
// 1..4 distinct eligible keys. Dependencies remain caller-owned and must
// support concurrent calls throughout the original recovery lifetime.
type ProviderDeletionBrowserConfig struct {
	TenantID                identity.TenantID
	Network, OrganizationID string
	Cookie                  authentication.BearerCredential
	CSRF                    session.CSRFToken
	CSRFKeys                []session.CSRFKey
	Deletion                ProviderDeletionConfig
}

func (ProviderDeletionBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderDeletionBrowserConfig(redacted)"))
}
func (ProviderDeletionBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderDeletionBrowserService exposes only native deletion admission and
// exact original recovery/retry. Each invocation requires current original
// cookie/CSRF custody and current org:sso-write deletion approval. A pending
// cascade establishes local provider denial, never cleanup completion. There
// is no provider I/O or cascade-worker selection; the immutable service is
// safe for concurrent calls.
type ProviderDeletionBrowserService struct{ provider *ProviderService }

func (ProviderDeletionBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderDeletionBrowserService(redacted)"))
}
func (ProviderDeletionBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderDeletionBrowserService validates local selection without I/O.
// Install the existing protocol, provider deletion/projector/pending receipt,
// session CSRF, organization authority, prepared-request, audit and outbox
// migrations first. WithProviderDeletion supplies this pool's primary
// organization owner; native Work fences the entire original session and
// current authority. No journal, cascade or command is created here.
func NewProviderDeletionBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderDeletionBrowserConfig) (*ProviderDeletionBrowserService, error) {
	if len(b.CSRFKeys) < 1 || len(b.CSRFKeys) > 4 {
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
	provider, err = provider.WithProviderDeletion(b.Deletion)
	if err != nil {
		return nil, err
	}
	provider.directoryBrowser = &directoryBrowserSession{token: b.CSRF, keys: keys}
	return &ProviderDeletionBrowserService{provider: provider}, nil
}

// ProviderDelete admits or recovers the exact original canonical provider/
// version request. Preserve both fields on repeat; there is no caller key or
// command. Unknown outcomes require this same method and request, not Retry.
// Earlier caller deadlines win and denied disclosure returns no cascade.
func (s *ProviderDeletionBrowserService) ProviderDelete(ctx context.Context, r sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error) {
	out, err := s.providerDeleteNative(ctx, r)
	return out, sso.ProviderDeleteV1Error(err)
}

// providerDeleteNative is ProviderDelete before its error is mapped onto the v1 variant.
func (s *ProviderDeletionBrowserService) providerDeleteNative(ctx context.Context, r sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderDeleteResult{}, sso.ErrInvalidInput
	}
	return s.provider.ProviderDelete(ctx, r)
}

// RetryProviderDelete starts or recovers one native successor only after the
// original exact request is authoritatively NotCommitted. failed is the native
// recovery error's command, not authority or an idempotency key. A committed,
// unknown or in-progress attempt cannot anchor another deletion attempt.
func (s *ProviderDeletionBrowserService) RetryProviderDelete(ctx context.Context, r sso.ProviderDeleteRequest, failed identity.CommandID) (sso.ProviderDeleteResult, error) {
	out, err := s.retryProviderDeleteNative(ctx, r, failed)
	return out, sso.ProviderDeleteV1Error(err)
}

// retryProviderDeleteNative is RetryProviderDelete before its error is mapped onto the v1 variant.
func (s *ProviderDeletionBrowserService) retryProviderDeleteNative(ctx context.Context, r sso.ProviderDeleteRequest, failed identity.CommandID) (sso.ProviderDeleteResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderDeleteResult{}, sso.ErrInvalidInput
	}
	return s.provider.RetryProviderDelete(ctx, r, failed)
}
