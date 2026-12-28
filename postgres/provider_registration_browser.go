package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// ProviderRegistrationAuthorization observes explicit fresh org:sso-write
// registration authority. Its exact decision context, policy revision, native
// actor epoch and exclusive deadline must describe the authority fenced by Work.
// It supports concurrent cancellable calls and runs outside native locks.
type ProviderRegistrationAuthorization interface {
	ObserveProviderRegistrationAuthorization(context.Context, authorization.DecisionContext, uint64) (ProviderRegistrationAuthorizationEvidence, error)
}

// ProviderRegistrationAuthorizationEvidence has the existing exact context,
// decision, epoch and deadline shape. It is not a transferable bearer grant.
type ProviderRegistrationAuthorizationEvidence = ProviderUpdateAuthorizationEvidence

// ProviderRegistrationBrowserConfig selects an original password cookie and a
// trusted fixed organization. Transport must reject mixed credentials and enforce
// the exact Origin. CSRFKeys selects 1..4 distinct eligible keys. Authority owns
// fresh explicit registration approval, not approval of any other operation.
// Dependencies remain caller-owned and must support concurrent calls.
type ProviderRegistrationBrowserConfig struct {
	TenantID                identity.TenantID
	Network, OrganizationID string
	Cookie                  authentication.BearerCredential
	CSRF                    session.CSRFToken
	CSRFKeys                []session.CSRFKey
	Authority               ProviderRegistrationAuthorization
}

func (ProviderRegistrationBrowserConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderRegistrationBrowserConfig(redacted)"))
}
func (ProviderRegistrationBrowserConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRegistrationBrowserConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderRegistrationBrowserRequest selects bounded static OIDC metadata,
// canonical distinct domains and a validated attribute mapping. There is no
// command, organization, discovery, credential or activation selector. Preserve
// every field and Key across retries; the existing prepared-key owner retains
// the sole original coordinator command. Input slices are borrowed until return.
type ProviderRegistrationBrowserRequest struct {
	Issuer         string
	StaticMetadata sso.OIDCStaticMetadata
	Domains        []string
	Mapping        sso.AttributeMapping
	Key            identity.IdempotencyKey
}

func (ProviderRegistrationBrowserRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderRegistrationBrowserRequest(redacted)"))
}
func (ProviderRegistrationBrowserRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderRegistrationBrowserRequest(redacted)")
}
func (ProviderRegistrationBrowserRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRegistrationBrowserRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderRegistrationBrowserService exposes disabled static OIDC registration
// only. Every invocation, including exact recovery, requires current original
// cookie/CSRF custody and fresh native org:sso-write approval. It performs no
// discovery/provider I/O and creates no verified domain, credential or login
// authority. The service is immutable and safe for concurrent calls.
type ProviderRegistrationBrowserService struct {
	provider      *ProviderService
	authorization ProviderRegistrationAuthorization
}

func (ProviderRegistrationBrowserService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.ProviderRegistrationBrowserService(redacted)"))
}
func (ProviderRegistrationBrowserService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRegistrationBrowserService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewProviderRegistrationBrowserService performs only local selection and
// validation. Install the existing provider, session CSRF, authority, prepared
// request-key, audit and outbox migrations first. The same pool's primary
// organization reader owns observations and protected Work fences. The pool,
// sessions, envelope and authorization owner must outlive the service.
func NewProviderRegistrationBrowserService(pool *database.Pool, c ProviderServiceConfig, b ProviderRegistrationBrowserConfig) (*ProviderRegistrationBrowserService, error) {
	if b.Authority == nil || len(b.CSRFKeys) < 1 || len(b.CSRFKeys) > 4 {
		return nil, sso.ErrInvalidInput
	}
	owner := reflect.ValueOf(b.Authority)
	if owner.Kind() == reflect.Pointer && owner.IsNil() {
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
	return &ProviderRegistrationBrowserService{provider: provider, authorization: b.Authority}, nil
}

func (s *ProviderRegistrationBrowserService) admit(ctx context.Context) (providerAdmission, error) {
	return s.provider.admitFreshProviderWrite(ctx, s.authorization.ObserveProviderRegistrationAuthorization)
}

func (s *ProviderRegistrationBrowserService) requireCurrentDisclosure(ctx context.Context) error {
	if _, err := s.admit(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, category := range []error{context.Canceled, context.DeadlineExceeded, sso.ErrForbidden} {
			if errors.Is(err, category) {
				return category
			}
		}
		return sso.ErrUnavailable
	}
	return nil
}

// ProviderRegisterOidc executes or recovers one exact original keyed metadata
// intent. Only the native missing-key preparation allocates the command and
// provider. Historical success returns its original disabled v1 projection and
// verification requirements, never current login authority. Unknown or pending
// outcomes must be reconciled with this same key, not another registration.
func (s *ProviderRegistrationBrowserService) ProviderRegisterOidc(ctx context.Context, r ProviderRegistrationBrowserRequest) (sso.ProviderRegisterOidcResult, error) {
	out, err := s.providerRegisterOidcNative(ctx, r)
	return out, sso.ProviderRegisterOidcV1Error(err)
}

// providerRegisterOidcNative is ProviderRegisterOidc before its error is mapped onto the v1 variant.
func (s *ProviderRegistrationBrowserService) providerRegisterOidcNative(ctx context.Context, r ProviderRegistrationBrowserRequest) (sso.ProviderRegisterOidcResult, error) {
	if s == nil || s.provider == nil || s.authorization == nil || ctx == nil || r.Key == (identity.IdempotencyKey{}) || validateProviderRegistrationShape(s.provider.updateOrganization, r.Issuer, r.StaticMetadata, r.Domains, r.Mapping) != nil {
		return sso.ProviderRegisterOidcResult{}, sso.ErrInvalidInput
	}
	provider := s.provider
	ctx, cancel := context.WithTimeout(ctx, provider.config.MaximumDuration)
	defer cancel()
	a, err := s.admit(ctx)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	metadata, _ := r.StaticMetadata.Spec()
	mapping, _ := r.Mapping.Spec()
	domains := slices.Clone(r.Domains)
	configuration, err := json.Marshal(providerConfiguration{Metadata: metadata, Mapping: mapping, Domains: domains})
	defer clear(configuration)
	if err != nil || len(configuration) > providerConfigurationMaximumBytes {
		return sso.ProviderRegisterOidcResult{}, sso.ErrInvalidInput
	}
	request := providerCommandInput{OrganizationID: provider.updateOrganization, Issuer: r.Issuer, Domains: domains, Mapping: r.Mapping}
	intent, err := provider.providerRegistrationIntent(request, configuration, true)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	p := &ProviderContributor{service: provider, request: request, admission: a, intent: intent, configuration: configuration, browserRegistration: s}
	out, err := provider.executeProviderRegistration(ctx, p, r.Key)
	return sso.ProviderRegisterOidcResult(out), err
}

func (s *ProviderService) providerRegistrationIntent(r providerCommandInput, configuration []byte, browser bool) (identity.RequestIntent, error) {
	digest := sha256.Sum256(configuration)
	fields := []identity.FeatureField{{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.OrganizationID}}}
	if !browser {
		fields = append(fields, identity.FeatureField{Name: "command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.CommandID)}})
	}
	fields = append(fields,
		identity.FeatureField{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		identity.FeatureField{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.PolicyID}},
	)
	if browser {
		fields = append(fields, identity.FeatureField{Name: "transport-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-cookie-static-oidc-registration-v1"}})
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	return intent, nil
}

func (p *ProviderContributor) bindProviderRegistrationBrowserCommand(b kernel.RequestKeyPreparationBinding) {
	if p.browserRegistration != nil {
		p.request.CommandID = b.Admission.CommandID
	}
}

func validateProviderRegistrationShape(organizationID, issuer string, metadata sso.OIDCStaticMetadata, domains []string, mapping sso.AttributeMapping) error {
	static, err := metadata.Spec()
	if err != nil || !providerID(organizationID) || issuer != static.Issuer || len(domains) < 1 || len(domains) > 128 {
		return sso.ErrInvalidInput
	}
	if _, err = mapping.Spec(); err != nil {
		return sso.ErrInvalidInput
	}
	seen := make(map[string]bool, len(domains))
	for _, domain := range domains {
		canonical, err := organization.CanonicalDomain(domain)
		if err != nil || canonical != domain || seen[domain] {
			return sso.ErrInvalidInput
		}
		seen[domain] = true
	}
	if strings.TrimSpace(issuer) != issuer {
		return sso.ErrInvalidInput
	}
	return nil
}
