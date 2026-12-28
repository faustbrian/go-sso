package postgres

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderCredentialsBrowserConfig selects original cookie/CSRF custody and
// trusted organization, ingress key and lifetime bounds. Authority is the
// separate fresh org:sso-credentials owner. Cookie is never bearer transport;
// transport must reject mixed credentials and enforce exact Origin. CSRFKeys
// selects 1..4 distinct eligible keys. Dependencies remain caller-owned and
// must support concurrent requests throughout the original recovery lifetime.
type ProviderCredentialsBrowserConfig struct {
	TenantID                 identity.TenantID
	Network, OrganizationID  string
	Cookie                   authentication.BearerCredential
	CSRF                     session.CSRFToken
	CSRFKeys                 []session.CSRFKey
	Authority                ProviderCredentialsAuthorization
	IngressKeyID             string
	MaximumReferenceLifetime time.Duration
}

func (ProviderCredentialsBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderCredentialsBrowserConfig(redacted)"))
}
func (ProviderCredentialsBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderCredentialsBrowserRequest replaces one disabled static
// provider's credential through opaque authenticated ingress. Preserve all
// fields and Key across retries. The existing native prepared-key owner alone
// allocates the command. No caller command, organization or protocol is selected.
type ProviderCredentialsBrowserRequest struct {
	ProviderID          string
	ExpectedVersion     uint64
	CredentialReference sso.EncryptedCredentialReference
	OverlapPolicy       sso.CredentialOverlapPolicy
	Key                 identity.IdempotencyKey
}

func (ProviderCredentialsBrowserRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderCredentialsBrowserRequest(redacted)"))
}
func (ProviderCredentialsBrowserRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderCredentialsBrowserRequest(redacted)")
}
func (ProviderCredentialsBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderCredentialsBrowserService exposes only native disabled static OIDC
// credential rotation. Every invocation and recovery requires current original
// cookie/CSRF custody and fresh org:sso-credentials approval. Historical results
// never grant current credential access or activate the provider. There is no
// provider network I/O; the immutable service supports concurrent callers.
type ProviderCredentialsBrowserService struct{ credentials *ProviderCredentialsService }

func (ProviderCredentialsBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderCredentialsBrowserService(redacted)"))
}
func (ProviderCredentialsBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderCredentialsBrowserService validates local selection without I/O.
// Install existing provider/update/credentials, session CSRF, organization
// authority, prepared-request, audit and outbox migrations first. This pool's
// primary organization reader and the existing complete-session Work fence
// own current authority. No journal, credentials or command are created here.
func NewProviderCredentialsBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderCredentialsBrowserConfig) (*ProviderCredentialsBrowserService, error) {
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
	primary, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: c.MaximumDuration, Clock: c.Clock})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	provider.config.Organizations = primary
	provider.directoryBrowser = &directoryBrowserSession{token: b.CSRF, keys: keys}
	credentials, err := NewProviderCredentialsService(provider, ProviderCredentialsConfig{Authorization: b.Authority, IngressKeyID: b.IngressKeyID, MaximumReferenceLifetime: b.MaximumReferenceLifetime})
	if err != nil {
		return nil, err
	}
	credentials.browserKey = true
	return &ProviderCredentialsBrowserService{credentials: credentials}, nil
}

// ProviderCredentialsRotate executes or recovers one exact original keyed
// rotation, without plaintext input or reveal. Current disabled/version/policy
// fences and original session apply. Unknown outcomes require this same key;
// recovery reports the original result without repeating its actual effect.
func (s *ProviderCredentialsBrowserService) ProviderCredentialsRotate(ctx context.Context, r ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	out, err := s.providerCredentialsRotateNative(ctx, r)
	return out, sso.ProviderCredentialsRotateV1Error(err)
}

// providerCredentialsRotateNative is ProviderCredentialsRotate before its error is mapped onto the v1 variant.
func (s *ProviderCredentialsBrowserService) providerCredentialsRotateNative(ctx context.Context, r ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	if s == nil || s.credentials == nil || r.CredentialReference.Context().Protocol != providerProtocolOIDC {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrInvalidInput
	}
	return s.credentials.rotate(ctx, sso.ProviderCredentialsRotateRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, CredentialReference: r.CredentialReference, OverlapPolicy: r.OverlapPolicy}, r.Key)
}
