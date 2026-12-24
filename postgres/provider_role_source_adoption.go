package postgres

import (
	"context"
	"fmt"
	"reflect"
	"strconv"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// ProviderRoleSourceAdoptionService explicitly selects projection-only native
// provider administration. It borrows the organization-bound ProviderService,
// authenticates each invocation with fresh org:sso-write authority, and installs
// no routes. The service and its borrowed dependencies are concurrency-safe.
type ProviderRoleSourceAdoptionService struct {
	provider      *ProviderService
	authorization ProviderUpdateAuthorization
}

// ProviderRoleSourceAdoptionRequest selects one existing enabled provider's
// exact metadata and effective mapping versions, not caller-authored source
// authority. Reuse the original IdempotencyKey to resolve an unknown outcome.
type ProviderRoleSourceAdoptionRequest struct {
	ProviderID      string
	ExpectedVersion uint64
	MappingVersion  uint64
	IdempotencyKey  identity.IdempotencyKey
}

// ProviderRoleSourceAdoptionResult acknowledges the original projection-only
// command. Adopted is true only for a committed receipt; replay is historical,
// not evidence that the source or provider is still eligible now.
type ProviderRoleSourceAdoptionResult struct {
	Completion sso.Completion
	Adopted    bool
}

// NewProviderRoleSourceAdoptionService opts an organization-bound bearer
// service into nondisruptive adoption of an existing enabled provider. The
// supplied owner must authorize projection adoption as org:sso-write; this is
// an explicit selection, not implicit consent from an ordinary update call.
//
// Install ProviderRoleSourceMigrationSource, ProviderDeletionMigrationSource,
// ProviderDeletionRoleProjectionMigrationSource and organization's role-source
// projection/deletion histories first. Unselected or legacy histories fail
// closed. Construction performs no I/O, backfill, or provider transition.
func NewProviderRoleSourceAdoptionService(provider *ProviderService, owner ProviderUpdateAuthorization) (*ProviderRoleSourceAdoptionService, error) {
	if provider == nil || provider.pool == nil || !providerID(provider.updateOrganization) || provider.directoryBrowser != nil || owner == nil {
		return nil, sso.ErrInvalidInput
	}
	value := reflect.ValueOf(owner)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, sso.ErrInvalidInput
	}
	primary, err := organizationpg.NewRepository(provider.pool, organizationpg.Config{MaximumDuration: provider.config.MaximumDuration, Clock: provider.config.Clock})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	bound := *provider
	bound.config.Organizations = primary
	return &ProviderRoleSourceAdoptionService{provider: &bound, authorization: owner}, nil
}

func (s *ProviderRoleSourceAdoptionService) admit(ctx context.Context) (providerAdmission, error) {
	return s.provider.admitFreshProviderWrite(ctx, s.authorization.ObserveProviderUpdateAuthorization)
}

// Adopt projects an absent source from the current locked provider. An existing
// source, even one already matching the provider, conflicts with a new request;
// only the exact original keyed request recovers its historical committed
// adoption. It never advances a provider or source version, revives a retired
// source, changes configuration, credentials,
// enforcement or sign-in availability, or assigns roles. Provider update's
// existing privileged risk action is retained, with a separate immutable
// adoption schema and contributor; ordinary ProviderUpdate is unchanged.
// All database effects, the required native audit and the source-adopted
// lifecycle notification share protected Work. The source receipt imports
// 0 -> ExpectedVersion; it does not report a provider-version transition.
func (s *ProviderRoleSourceAdoptionService) Adopt(ctx context.Context, request ProviderRoleSourceAdoptionRequest) (ProviderRoleSourceAdoptionResult, error) {
	var result ProviderRoleSourceAdoptionResult
	if s == nil || s.provider == nil || ctx == nil || !providerID(request.ProviderID) || request.ExpectedVersion == 0 || request.MappingVersion == 0 || request.IdempotencyKey == (identity.IdempotencyKey{}) {
		return result, sso.ErrInvalidInput
	}
	native := s.provider
	ctx, cancel := context.WithTimeout(ctx, native.config.MaximumDuration)
	defer cancel()
	admission, err := s.admit(ctx)
	if err != nil {
		return result, err
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: native.updateOrganization}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: request.ProviderID}},
		{Name: "provider-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: request.ExpectedVersion}},
		{Name: "mapping-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: request.MappingVersion}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: native.config.PolicyID}},
	})
	if err != nil {
		return result, sso.ErrInvalidInput
	}
	phase := &providerRoleSourceAdoptionPhase{service: s, request: request, admission: admission, intent: intent}
	if err := phase.compose(); err != nil {
		return result, err
	}
	bound, _ := admission.session.Session.Bindings()
	operation := providerRoleSourceAdoptionOperation()
	caller := native.kernelDecisionFor(bound.UserID, "identity.request-admission", operation.OperationID, operation.OperationID)
	scope := kernel.RequestKeyScope{TenantID: bound.TenantID, ActorID: identity.ActorID(bound.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: operation.OperationID}
	key, retained, err := phase.coordinator.ResolvePreparedRequestKey(ctx, scope, request.IdempotencyKey, intent, caller, phase.registration(), phase)
	defer clear(retained)
	if err != nil {
		return result, providerError(ctx, err)
	}
	original, err := phase.RestoreRequestKey(ctx, key, retained)
	if err != nil {
		return result, providerError(ctx, err)
	}
	if phase.binding != original {
		query := native.kernelDecisionFor(bound.UserID, "identity.user", string(bound.UserID), operation.OperationID)
		result.Completion, err = phase.coordinator.RecoverPreparedFeatureCommand(ctx, providerRecovery(original), query, phase.registration(), phase)
	} else {
		var plan kernel.CommandPlan
		plan, err = phase.plan(false)
		if err == nil {
			result.Completion, err = phase.coordinator.ExecutePreparedFeature(ctx, phase.command, plan)
		}
	}
	if err != nil || result.Completion.Outcome != identity.CommitOutcomeCommitted {
		return result, providerError(ctx, err)
	}
	if _, err := s.admit(ctx); err != nil {
		// A disclosure denial does not revoke the acknowledged native commit.
		return result, err
	}
	receipt := result.Completion.Feature
	if result.Completion.Binding != original || receipt == nil || receipt.Operation != operation || receipt.BeforeVersion != 0 || receipt.AfterVersion != request.ExpectedVersion {
		return result, sso.ErrUnavailable
	}
	result.Adopted = true
	return result, nil
}

func (p *providerRoleSourceAdoptionPhase) compose() error {
	native := p.service.provider
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return sso.ErrInvalidInput
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return sso.ErrInvalidInput
	}
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{native.directory, native.config.Counters, audits, lifecycle, p})
	if err != nil {
		return sso.ErrInvalidInput
	}
	p.coordinator, err = kernel.NewCoordinatorWithRequestKeys(native.pool, p.registry, native.config.Coordinator, native.config.RequestKeys)
	return providerError(nil, err)
}

func (ProviderRoleSourceAdoptionService) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "postgres.ProviderRoleSourceAdoptionService(redacted)")
}

func (ProviderRoleSourceAdoptionRequest) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "postgres.ProviderRoleSourceAdoptionRequest(redacted)")
}

func (ProviderRoleSourceAdoptionResult) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "postgres.ProviderRoleSourceAdoptionResult(redacted)")
}

func (ProviderRoleSourceAdoptionService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRoleSourceAdoptionService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRoleSourceAdoptionRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRoleSourceAdoptionRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRoleSourceAdoptionResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderRoleSourceAdoptionResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func providerRoleSourceAdoptionVersions(request ProviderRoleSourceAdoptionRequest) (string, string) {
	return strconv.FormatUint(request.ExpectedVersion, 10), strconv.FormatUint(request.MappingVersion, 10)
}
