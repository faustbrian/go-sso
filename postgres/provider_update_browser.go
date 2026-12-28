package postgres

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderUpdateBrowserConfig selects one original browser request and a trusted
// organization. Cookie is the original cookie token, never bearer transport.
// The transport must reject mixed credentials and enforce the exact Origin.
// CSRFKeys selects 1..4 distinct eligible keys; Authority is the real native
// policy owner, including its durable authorization epoch and decision deadline.
// All dependencies remain caller-owned and must support concurrent calls.
type ProviderUpdateBrowserConfig struct {
	TenantID                identity.TenantID
	Network, OrganizationID string
	Cookie                  authentication.BearerCredential
	CSRF                    session.CSRFToken
	CSRFKeys                []session.CSRFKey
	Authority               ProviderUpdateAuthorization
}

func (ProviderUpdateBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderUpdateBrowserConfig(redacted)"))
}
func (ProviderUpdateBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderUpdateBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderUpdateBrowserRequest replaces only non-secret disabled static
// OIDC/OAuth2 settings. Preserve every field and Key across retries. The existing
// coordinator allocates and retains the command; callers cannot select it.
type ProviderUpdateBrowserRequest struct {
	ProviderID      string
	ExpectedVersion uint64
	Configuration   sso.TypedProviderConfiguration
	Mapping         sso.AttributeMapping
	Key             identity.IdempotencyKey
}

func (ProviderUpdateBrowserRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderUpdateBrowserRequest(redacted)"))
}
func (ProviderUpdateBrowserRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderUpdateBrowserRequest(redacted)")
}
func (ProviderUpdateBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderUpdateBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderUpdateBrowserService exposes only disabled static provider updates.
// Each invocation reauthenticates original cookie/CSRF custody and current native
// authority, including recovery. It performs no provider network I/O and exposes
// no registration, enablement, discovery, SAML or credential lifecycle operation.
type ProviderUpdateBrowserService struct{ provider *ProviderService }

func (ProviderUpdateBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderUpdateBrowserService(redacted)"))
}
func (ProviderUpdateBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderUpdateBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderUpdateBrowserService performs only local selection and validation.
// Install the existing provider/update, session CSRF, authority, prepared-key,
// audit and outbox migrations first. Organization observations use this pool's
// primary owner and are rechecked with original-session authority inside Work.
// The pool, sessions, envelope and authorization owner must outlive the service.
func NewProviderUpdateBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderUpdateBrowserConfig) (*ProviderUpdateBrowserService, error) {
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
	primary, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: c.MaximumDuration, Clock: c.Clock})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	provider.config.Organizations = primary
	provider.directoryBrowser = &directoryBrowserSession{token: b.CSRF, keys: keys}
	provider.updateAuthorization = b.Authority
	provider.oauthRegistration = true
	return &ProviderUpdateBrowserService{provider: provider}, nil
}

// ProviderUpdate executes or recovers one exact keyed browser intent. Zero
// service, request or key fails closed. Earlier deadlines win; the original
// session, actor, organization and authorization versions fence every write.
func (s *ProviderUpdateBrowserService) ProviderUpdate(ctx context.Context, r ProviderUpdateBrowserRequest) (sso.ProviderUpdateResult, error) {
	out, err := s.providerUpdateNative(ctx, r)
	return out, sso.ProviderUpdateV1Error(err)
}

// providerUpdateNative is ProviderUpdate before its error is mapped onto the v1 variant.
func (s *ProviderUpdateBrowserService) providerUpdateNative(ctx context.Context, r ProviderUpdateBrowserRequest) (sso.ProviderUpdateResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderUpdateResult{}, sso.ErrInvalidInput
	}
	return s.provider.providerUpdate(ctx, sso.ProviderUpdateRequest{
		ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion,
		Configuration: r.Configuration, Mapping: r.Mapping, IdempotencyKey: r.Key,
	}, true)
}

func (p *ProviderContributor) bindProviderUpdateBrowserCommand(b kernel.RequestKeyPreparationBinding) {
	if p.service.directoryBrowser == nil || p.update == nil {
		return
	}
	// Prepared-key custody already allocates the stable command before calling
	// the native codec. Do not admit a second key or put a command in browser
	// semantic intent; a racing candidate must restore the retained winner.
	p.request.CommandID = b.Admission.CommandID
	p.update.CommandID = b.Admission.CommandID
}
