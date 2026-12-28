package postgres

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

// EnforcementDeactivationConfig selects ordinary password/TOTP administration
// and the durable command receipt policy. No provider or emergency recovery
// owner is needed to disable an organization's enforcement policy.
type EnforcementDeactivationConfig struct {
	Administration EnforcementAdminAdmissionConfig
	PolicyID       string
	Coordinator    kernel.CoordinatorConfig
}

func (EnforcementDeactivationConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.EnforcementDeactivationConfig(redacted)"))
}

func (EnforcementDeactivationConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (EnforcementDeactivationConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementDeactivationRequest names one exact required policy revision.
// The original ordinary cookie and CSRF proof determine the actor and TOTP
// authority; the caller cannot select recovery exclusions. The transport must
// independently validate the browser origin before calling Deactivate.
type EnforcementDeactivationRequest struct {
	Authentication  EnforcementAdminRequest
	CommandID       identity.CommandID
	ExpectedVersion uint64
	// VerifiedDomains declares the current required revision's recorded domain
	// set (1..128 unique canonical domains). It is never trusted: deactivation
	// compares it exactly with the recorded set under the policy row lock and
	// fails with a conflict that does not reveal which element differed. A
	// revision with no recorded set, activated before
	// EnforcementPolicyDomainsMigrationSource, always conflicts here; recover it
	// with the emergency break-glass disable, then activate it again, which
	// records its domain.
	VerifiedDomains []string
}

func (EnforcementDeactivationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementDeactivationRequest(redacted)"))
}
func (EnforcementDeactivationRequest) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.EnforcementDeactivationRequest(redacted)")
}
func (EnforcementDeactivationRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementDeactivationRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementDeactivationResult contains the disabled successor policy and
// its exact durable receipt. It never includes or issues recovery credentials.
type EnforcementDeactivationResult struct {
	Policy  sso.EnforcementPolicy
	Receipt identity.CommandResult
}

// EnforcementDeactivationService owns ordinary required-to-disabled updates.
// It borrows the primary pool, starts no background work, and is safe for
// concurrent calls. It cannot establish emergency recovery authority or alter
// provider configuration. Its zero value is invalid.
type EnforcementDeactivationService struct {
	pool              *database.Pool
	directory         *kernel.Repository
	admin             *EnforcementAdminAdmissionService
	policyID          string
	coordinatorConfig kernel.CoordinatorConfig
}

func (*EnforcementDeactivationService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.EnforcementDeactivationService(redacted)"))
}
func (*EnforcementDeactivationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*EnforcementDeactivationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewEnforcementDeactivationService binds ordinary administration and receipt
// lookup to the same primary. It performs no I/O or schema migration and does
// not require an available provider, verified route or break-glass grant.
func NewEnforcementDeactivationService(pool *database.Pool, config EnforcementDeactivationConfig) (*EnforcementDeactivationService, error) {
	if pool == nil || pool.Raw() == nil || !providerID(config.PolicyID) {
		return nil, sso.ErrInvalidInput
	}
	admin, err := NewEnforcementAdminAdmissionService(pool, config.Administration)
	if err != nil {
		return nil, err
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.Administration.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	coordinator := config.Coordinator
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.QueryPolicy != nil {
		query := *coordinator.QueryPolicy
		coordinator.QueryPolicy = &query
	}
	// Original ordinary admission is fenced in both protected callbacks. A
	// separate prepare/sign-in profile must not replace that sealed authority.
	coordinator.AdmissionPolicy, coordinator.FinalAuthentication = nil, nil
	service := &EnforcementDeactivationService{pool: pool, directory: directory, admin: admin,
		policyID: config.PolicyID, coordinatorConfig: coordinator}
	if _, _, err := service.coordinator(&enforcementDeactivationPhase{}); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return service, nil
}

// Deactivate requires a fresh ordinary password/TOTP cookie, its synchronizer,
// and current org:sso-enforce authority. The exact required policy revision,
// cleared recovery binding, audit and lifecycle result commit atomically.
// Stale revisions do not change policy. After an unknown outcome, recover the
// original CommandID; do not repeat the mutation under a new identity.
func (s *EnforcementDeactivationService) Deactivate(ctx context.Context, request EnforcementDeactivationRequest) (EnforcementDeactivationResult, error) {
	out, err := s.deactivateNative(ctx, request)
	return out, sso.EnforcementUpdateV1Error(err)
}

// deactivateNative is Deactivate before its error is mapped onto the v1 variant.
func (s *EnforcementDeactivationService) deactivateNative(ctx context.Context, request EnforcementDeactivationRequest) (EnforcementDeactivationResult, error) {
	return s.deactivate(ctx, request, string(request.CommandID), enforcementV1Declaration{})
}

func (s *EnforcementDeactivationService) deactivate(ctx context.Context, request EnforcementDeactivationRequest, correlation string, declared enforcementV1Declaration) (EnforcementDeactivationResult, error) {
	var out EnforcementDeactivationResult
	if ctx == nil || s == nil || s.admin == nil || !validEnforcementDeactivationPredecessor(request.ExpectedVersion) || !providerID(correlation) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.CommandID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	if err := sso.ValidateEnforcementDomains(request.VerifiedDomains); err != nil {
		return out, sso.ErrInvalidInput
	}
	domains := slices.Sorted(slices.Values(request.VerifiedDomains))
	ctx, cancel := context.WithTimeout(ctx, s.admin.maximum)
	defer cancel()

	admission, err := s.admin.Observe(ctx, request.Authentication)
	if err != nil {
		return out, err
	}
	factor, err := admission.state.session.Session.MFAAuthentication().Bindings()
	if err != nil {
		return out, sso.ErrForbidden
	}
	actor, err := newEnforcementRecoveryOwner(admission.Actor(), factor)
	if err != nil {
		return out, sso.ErrForbidden
	}
	tenant, organization := request.Authentication.TenantID, request.Authentication.OrganizationID
	binding := identity.CommandBinding{CommandID: request.CommandID, TenantID: tenant, UserID: actor.user,
		ActorID: identity.ActorID(actor.user), ActorKind: authorization.SubjectUser, RecordID: string(organization),
		OperationID: enforcementAdminUpdate.OperationID, SchemaID: enforcementAdminUpdate.SchemaID, SchemaVersion: enforcementAdminUpdate.SchemaVersion,
		PolicyID: s.policyID, PolicyVersion: uint64(s.admin.policy), CorrelationID: correlation}
	if err := declared.requireDeactivation(); err != nil {
		return out, err
	}
	command, err := newEnforcementDeactivationCommand(binding, actor, request.ExpectedVersion, domains, declared)
	if err != nil {
		return out, providerError(ctx, err)
	}
	phase := &enforcementDeactivationPhase{command: command, admin: s.admin, admission: admission, csrf: request.Authentication.CSRF, domains: domains,
		lifecycle: kernel.LifecyclePlan{EventType: enforcementActivationEvent, BeforeVersion: request.ExpectedVersion, AfterVersion: request.ExpectedVersion + 1}}
	coordinator, registry, err := s.coordinator(phase)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	receipt, err := commitEnforcementMutation(ctx, coordinator, registry, binding, command,
		kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: enforcementAdminUpdate}, phase.lifecycle, admission.state.evaluated)
	out.Receipt = receipt
	if err != nil {
		return out, err
	}
	mode, err := sso.ParseEnforcementMode("disabled")
	if err != nil {
		return out, sso.ErrUnavailable
	}
	policy, err := sso.NewEnforcementPolicy(sso.EnforcementPolicySpec{TenantID: tenant, OrganizationID: organization, Version: phase.lifecycle.AfterVersion, Mode: mode})
	if err != nil {
		return out, sso.ErrUnavailable
	}
	return EnforcementDeactivationResult{Policy: policy, Receipt: receipt}, nil
}

func newEnforcementDeactivationCommand(binding identity.CommandBinding, actor enforcementRecoveryOwner, expectedVersion uint64, domains []string, declared enforcementV1Declaration) (identity.Command, error) {
	if !validEnforcementDeactivationPredecessor(expectedVersion) || binding.UserID != actor.user {
		return identity.Command{}, identity.ForbiddenError{}
	}
	// The MFA owner consumes these original actor fields even though the
	// disabled successor deliberately retains no recovery exclusion.
	fields := append(actor.fields(binding.RecordID),
		identity.FeatureField{Name: "sso.enforcement.mode", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "disabled"}},
		identity.FeatureField{Name: "sso.enforcement.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: expectedVersion}},
		// Domains never contain a newline, so the sorted join is injective.
		identity.FeatureField{Name: "sso.enforcement.verified-domains", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: strings.Join(domains, "\n")}},
	)
	fields, err := declared.bind(fields)
	if err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: enforcementAdminUpdate, Fields: fields})
}

func (s *EnforcementDeactivationService) coordinator(phase *enforcementDeactivationPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	return newEnforcementMutationCoordinator(s.pool, s.directory, phase, s.coordinatorConfig)
}

// Recover reads only the exact original receipt under the configured primary
// query policy. It does not authenticate anew, apply another policy transition
// or create recovery credentials.
func (s *EnforcementDeactivationService) Recover(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.admin == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	if query.OperationID != enforcementAdminUpdate.OperationID || query.ActorKind != authorization.SubjectUser || query.ActorID != identity.ActorID(query.UserID) ||
		!providerID(string(query.UserID)) || !providerID(query.RecordID) || query.AnonymousFlowID != "" || query.LinkMode != 0 {
		return identity.CommandResult{}, sso.ErrForbidden
	}
	coordinator, _, err := s.coordinator(&enforcementDeactivationPhase{})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	result, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
	return result, providerError(ctx, err)
}
