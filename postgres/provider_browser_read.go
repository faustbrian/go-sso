package postgres

import (
	"context"
	"fmt"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderBrowserReadConfig selects one original browser cookie and trusted
// tenant/organization. Cookie is never an Authorization header; the transport
// must reject mixed credentials. Reads require no CSRF token or Origin proof.
// Dependencies remain caller-owned and must support concurrent requests.
type ProviderBrowserReadConfig struct {
	TenantID                identity.TenantID
	Network, OrganizationID string
	Cookie                  authentication.BearerCredential
}

func (ProviderBrowserReadConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderBrowserReadConfig(redacted)"))
}
func (ProviderBrowserReadConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderBrowserReadConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderBrowserReadListRequest selects a bounded page in the configured
// organization. Cursor is an opaque provider identity, not authorization.
type ProviderBrowserReadListRequest struct {
	Cursor sso.ProviderID
	Limit  uint32
}

// ProviderBrowserReadService exposes only safe provider Get and List. Every
// invocation reauthenticates the original password cookie and current native
// org:sso-read authority. No provider credentials are opened, network requests
// made, or provider mutation profiles selected. The service is concurrency-safe.
type ProviderBrowserReadService struct{ provider *ProviderService }

func (ProviderBrowserReadService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderBrowserReadService(redacted)"))
}
func (ProviderBrowserReadService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderBrowserReadService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderBrowserReadService performs only local selection and validation.
// Install the existing provider protocol, enforcement policy, session CSRF and
// organization authority migrations first. A persisted enforcement policy is
// required; reads never initialize an absent policy or invent its revision.
// The configured pool's primary organization owner
// supplies live authority; neither the request nor a configured alternate
// organization reader can replace it. The pool and session owner must outlive
// the service. Zero or incomplete selection fails closed.
func NewProviderBrowserReadService(pool *database.Pool, c ProviderServiceConfig, b ProviderBrowserReadConfig) (*ProviderBrowserReadService, error) {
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
	provider.directoryBrowser = &directoryBrowserSession{}
	provider.browserReadMetadata = true
	return &ProviderBrowserReadService{provider: provider}, nil
}

// ProviderGet returns the unchanged native safe projection of one exact provider
// in the configured organization. Missing and foreign providers share the native
// redacted denial. Earlier caller deadlines win; cancellation yields no result.
func (s *ProviderBrowserReadService) ProviderGet(ctx context.Context, id sso.ProviderID) (sso.ProviderGetResult, error) {
	out, err := s.providerGetNative(ctx, id)
	return out, sso.ProviderGetV1Error(err)
}

// providerGetNative is ProviderGet before its error is mapped onto the v1 variant.
func (s *ProviderBrowserReadService) providerGetNative(ctx context.Context, id sso.ProviderID) (sso.ProviderGetResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderGetResult{}, sso.ErrInvalidInput
	}
	return s.provider.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: s.provider.updateOrganization, ProviderID: id})
}

// ProviderList returns at most 100 unchanged native safe projections in stable
// provider-ID order. Each continuation rechecks original cookie and organization
// authority; no prior result grants authority. Earlier caller deadlines win.
func (s *ProviderBrowserReadService) ProviderList(ctx context.Context, r ProviderBrowserReadListRequest) (sso.ProviderListResult, error) {
	out, err := s.providerListNative(ctx, r)
	return out, sso.ProviderListV1Error(err)
}

// providerListNative is ProviderList before its error is mapped onto the v1 variant.
func (s *ProviderBrowserReadService) providerListNative(ctx context.Context, r ProviderBrowserReadListRequest) (sso.ProviderListResult, error) {
	if s == nil || s.provider == nil {
		return sso.ProviderListResult{}, sso.ErrInvalidInput
	}
	return s.provider.ProviderList(ctx, sso.ProviderListRequest{OrganizationID: s.provider.updateOrganization, Cursor: r.Cursor, Limit: r.Limit})
}
