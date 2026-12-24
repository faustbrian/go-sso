package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// EnforcementUpdateKeyedConfig selects the existing kernel request-key owner
// and authenticated input envelope. Install the existing request-key preparation
// migrations before use. Dependencies remain caller-owned and concurrency-safe.
type EnforcementUpdateKeyedConfig struct {
	RequestKeys  kernel.RequestKeyConfig
	Envelope     *envelope.Service
	KeyReference string
}

func (EnforcementUpdateKeyedConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.EnforcementUpdateKeyedConfig(redacted)"))
}
func (EnforcementUpdateKeyedConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementUpdateKeyedConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementUpdateKeyedRequest is the v1 identity.sso.enforcement.update
// request for a browser, which holds no server-owned command identity: Key is
// mapped to a server-owned CommandID through the request-key owner, so the
// same Key and request replay the original completion and the same Key with
// another request conflicts. VerifiedDomains (1..128 canonical, unique) and
// RecoveryExclusions (0..32) are declared, never trusted: they must equal the
// sets native activation or deactivation derives. Preserve the entire request
// and Key across retries. Current password/TOTP cookie and CSRF custody are
// rechecked every time. The transport must reject mixed credentials and
// enforce its exact trusted Origin. No command ID, actor or factor is supplied.
type EnforcementUpdateKeyedRequest struct {
	Authentication     EnforcementAdminRequest
	ExpectedVersion    uint64
	Mode               sso.EnforcementMode
	VerifiedDomains    []string
	RecoveryExclusions []sso.RecoveryExclusion
	Key                identity.IdempotencyKey
}

func (EnforcementUpdateKeyedRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.EnforcementUpdateKeyedRequest(redacted)"))
}
func (EnforcementUpdateKeyedRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementUpdateKeyedRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnforcementUpdateKeyedService adds original-request custody to the existing
// activation/deactivation owners, not another mutation or journal. It borrows
// their primary and dependencies, starts no goroutines and is concurrency-safe.
type EnforcementUpdateKeyedService struct {
	activation   *EnforcementActivationService
	deactivation *EnforcementDeactivationService
	config       EnforcementUpdateKeyedConfig
}

func (EnforcementUpdateKeyedService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.EnforcementUpdateKeyedService(redacted)"))
}
func (EnforcementUpdateKeyedService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementUpdateKeyedService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewEnforcementUpdateKeyedService selects already configured native owners on
// the same primary, policy ID and authorization revision. It performs no I/O.
// The owners, pool and envelope must outlive the returned service.
func NewEnforcementUpdateKeyedService(activation *EnforcementActivationService, deactivation *EnforcementDeactivationService, config EnforcementUpdateKeyedConfig) (*EnforcementUpdateKeyedService, error) {
	if activation == nil || deactivation == nil || activation.pool == nil || activation.pool != deactivation.pool ||
		activation.admin == nil || deactivation.admin == nil || activation.issuer == nil ||
		activation.admin.policy != deactivation.admin.policy || activation.policyID != deactivation.policyID ||
		!providerID(activation.policyID) || config.RequestKeys.Policy.PolicyVersion != uint64(activation.admin.policy) ||
		activation.coordinatorConfig.QueryPolicy == nil || deactivation.coordinatorConfig.QueryPolicy == nil ||
		activation.coordinatorConfig.QueryPolicy.PolicyVersion != config.RequestKeys.Policy.PolicyVersion ||
		deactivation.coordinatorConfig.QueryPolicy.PolicyVersion != config.RequestKeys.Policy.PolicyVersion ||
		config.Envelope == nil || !providerID(config.KeyReference) {
		return nil, sso.ErrInvalidInput
	}
	s := &EnforcementUpdateKeyedService{activation: activation, deactivation: deactivation, config: config}
	owner := &enforcementUpdateKeyedOwner{FeatureExecutionContributor: &enforcementActivationPhase{}, service: s}
	if _, err := s.coordinator(owner, true); err != nil {
		return nil, sso.ErrInvalidInput
	}
	owner.FeatureExecutionContributor = &enforcementDeactivationPhase{}
	if _, err := s.coordinator(owner, false); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return s, nil
}

// v1Request is the keyed request as the v1 request it maps to, under the
// mapped server-owned command ID.
func (r EnforcementUpdateKeyedRequest) v1Request(command sso.CommandID) sso.EnforcementUpdateRequest {
	return sso.EnforcementUpdateRequest{CommandID: command, OrganizationID: r.Authentication.OrganizationID, ExpectedVersion: r.ExpectedVersion,
		VerifiedDomains: slices.Clone(r.VerifiedDomains), Mode: r.Mode, RecoveryExclusions: slices.Clone(r.RecoveryExclusions), IdempotencyKey: r.Key}
}

// declaration is the request's declared, never trusted sets in canonical order.
func (r EnforcementUpdateKeyedRequest) declaration() enforcementV1Declaration {
	return enforcementV1Declaration{selected: true, key: r.Key,
		domains: slices.Sorted(slices.Values(r.VerifiedDomains)), exclusions: slices.Clone(r.RecoveryExclusions)}
}

// validateEnforcementUpdateKeyedRequest applies the v1 request's closed shape,
// checked with a placeholder command ID because the browser supplies none.
func validateEnforcementUpdateKeyedRequest(r EnforcementUpdateKeyedRequest) error {
	if !providerID(string(r.Authentication.TenantID)) || !providerID(string(r.Authentication.OrganizationID)) || r.Key == (identity.IdempotencyKey{}) {
		return sso.ErrInvalidInput
	}
	placeholder, err := identity.NewCommandID()
	if err != nil {
		return sso.ErrUnavailable
	}
	return r.v1Request(placeholder).Validate()
}

// Update runs the v1 identity.sso.enforcement.update operation for a browser.
// Only the acknowledged new mapping winner runs activation or deactivation,
// under the mapped command ID; every other matching call recovers that
// original journal, even if none has appeared yet, and never creates a
// replacement command. Current fresh org:sso-enforce authority is required
// before lookup and disclosure; required-mode calls also recheck independent
// recovery readiness. Earlier caller deadlines win. No current policy is used
// to infer past success. Errors are the v1 operation's variants.
func (s *EnforcementUpdateKeyedService) Update(ctx context.Context, r EnforcementUpdateKeyedRequest) (sso.EnforcementUpdateResult, error) {
	out, err := s.updateNative(ctx, r)
	return out, sso.EnforcementUpdateV1Error(err)
}

// updateNative is Update before its error is mapped onto the v1 variant.
func (s *EnforcementUpdateKeyedService) updateNative(ctx context.Context, r EnforcementUpdateKeyedRequest) (sso.EnforcementUpdateResult, error) {
	var out sso.EnforcementUpdateResult
	if ctx == nil || s == nil || s.activation == nil || s.deactivation == nil {
		return out, sso.ErrInvalidInput
	}
	if err := validateEnforcementUpdateKeyedRequest(r); err != nil {
		return out, err
	}
	required := r.Mode.Name() == "required"
	admin := s.deactivation.admin
	if required {
		admin = s.activation.admin
	}
	if admin == nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, admin.maximum)
	defer cancel()
	admission, err := s.observe(ctx, r, required)
	if err != nil {
		return out, err
	}
	declared := r.declaration()
	intent, err := enforcementUpdateKeyedIntent(r, declared, s.activation.policyID, s.config.KeyReference)
	if err != nil {
		return out, err
	}
	owner := &enforcementUpdateKeyedOwner{FeatureExecutionContributor: &enforcementDeactivationPhase{}, service: s, request: r, actor: admission.Actor(), intent: intent}
	if required {
		owner.FeatureExecutionContributor = &enforcementActivationPhase{}
	}
	coordinator, err := s.coordinator(owner, required)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	feature := kernel.FeatureRegistration{Contributor: enforcementAdminContributor, Operation: enforcementAdminUpdate}
	scope := kernel.RequestKeyScope{TenantID: r.Authentication.TenantID, ActorID: identity.ActorID(admission.Actor()), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: enforcementAdminUpdate.OperationID}
	caller := s.decision(r, admission.Actor(), "identity.request-admission", enforcementAdminUpdate.OperationID)
	prepared, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, r.Key, intent, caller, feature, owner)
	defer clear(wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	original, err := owner.RestoreRequestKey(ctx, prepared, wire)
	if err != nil {
		return out, err
	}
	var receipt identity.CommandResult
	if owner.candidate == original {
		if required {
			targets := make([]enforcementActivationTarget, 0, len(declared.domains))
			for _, domain := range declared.domains {
				targets = append(targets, enforcementActivationTarget{domain: domain})
			}
			var result EnforcementActivationResult
			result, err = s.activation.activate(ctx, EnforcementActivationRequest{Authentication: r.Authentication, CommandID: original.CommandID, ExpectedVersion: r.ExpectedVersion},
				targets, original.CorrelationID, declared)
			receipt = result.Receipt
		} else {
			var result EnforcementDeactivationResult
			result, err = s.deactivation.deactivate(ctx, EnforcementDeactivationRequest{Authentication: r.Authentication, CommandID: original.CommandID,
				ExpectedVersion: r.ExpectedVersion, VerifiedDomains: declared.domains}, original.CorrelationID, declared)
			receipt = result.Receipt
		}
		if err != nil && receipt.Binding.CommandID == original.CommandID && errors.As(err, new(errEnforcementJournaled)) {
			receipt, err = s.replayEnforcementUpdate(ctx, r.Authentication, admission, receipt, required)
		}
	} else {
		query := providerRecovery(original)
		caller = s.decision(r, admission.Actor(), "identity.user", string(admission.Actor()))
		receipt, err = coordinator.RecoverPreparedFeatureCommand(ctx, query, caller, feature, owner)
	}
	if receipt.Binding.CommandID == "" {
		if err == nil {
			return out, sso.ErrUnavailable
		}
		return out, enforcementV1Error(providerError(ctx, err))
	}
	if _, disclosureErr := s.observe(ctx, r, required); disclosureErr != nil {
		return sso.EnforcementUpdateResult{}, disclosureErr
	}
	return enforcementUpdateKeyedProjection(r, original, receipt, providerError(ctx, err))
}

// enforcementUpdateKeyedProjection discloses only the original mapped
// command's own receipt. An operation error keeps its class (unknown commit
// as the unknown completion); without one, a committed receipt is its
// historical v1 result, an unknown or pending one the unknown completion and
// a not-committed one a conflict. A receipt of another command or
// correlation discloses nothing.
func enforcementUpdateKeyedProjection(r EnforcementUpdateKeyedRequest, original identity.CommandBinding, receipt identity.CommandResult, operationErr error) (sso.EnforcementUpdateResult, error) {
	if receipt.Binding != original || receipt.Validate() != nil {
		return sso.EnforcementUpdateResult{}, sso.ErrUnavailable
	}
	mapped := r.v1Request(original.CommandID)
	domains := r.declaration().domains
	if operationErr != nil {
		// A refusal keeps its own class: a lockout, forbidden or unavailable
		// outcome inside Work must not become a conflict. Only a recovered or
		// replayed receipt (no error) is disclosed by its outcome.
		var unknown identity.UnknownCommitError
		if errors.As(operationErr, &unknown) {
			return enforcementV1Unknown(receipt, original.UserID, mapped, original.CorrelationID)
		}
		return sso.EnforcementUpdateResult{}, enforcementV1Error(operationErr)
	}
	return enforcementV1Disclose(receipt, original.UserID, mapped, original.CorrelationID, domains)
}

func (s *EnforcementUpdateKeyedService) observe(ctx context.Context, r EnforcementUpdateKeyedRequest, required bool) (EnforcementAdminAdmission, error) {
	admin := s.deactivation.admin
	if required {
		admin = s.activation.admin
	}
	admission, err := admin.Observe(ctx, r.Authentication)
	if err != nil {
		return EnforcementAdminAdmission{}, err
	}
	if required {
		if _, err := s.activation.issuer.observeEnforcementRecovery(ctx, r.Authentication, admission); err != nil {
			return EnforcementAdminAdmission{}, err
		}
	}
	return admission, nil
}

func (s *EnforcementUpdateKeyedService) coordinator(owner *enforcementUpdateKeyedOwner, required bool) (*kernel.Coordinator, error) {
	pool, directory, config := s.deactivation.pool, s.deactivation.directory, s.deactivation.coordinatorConfig
	if required {
		pool, directory, config = s.activation.pool, s.activation.directory, s.activation.coordinatorConfig
	}
	_, registry, err := newEnforcementMutationCoordinator(pool, directory, owner, config)
	if err != nil {
		return nil, err
	}
	return kernel.NewCoordinatorWithRequestKeys(pool, registry, config, s.config.RequestKeys)
}

func (s *EnforcementUpdateKeyedService) decision(r EnforcementUpdateKeyedRequest, actor identity.UserID, kind, id string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.RequestKeys.Policy.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(r.Authentication.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)},
		Action: authorization.Action(enforcementAdminUpdate.OperationID), Resource: authorization.Resource{Type: authorization.ResourceType(kind), ID: authorization.ResourceID(id)},
	}}
}

// EnforcementRecoveryExclusion is the caller's own derived recovery exclusion:
// the values a required-mode update must declare, with PolicyVersion set to
// the request's ExpectedVersion+1. It names identifiers and versions only and
// carries no factor secret.
type EnforcementRecoveryExclusion struct {
	UserID                 identity.UserID
	FactorID               identity.CommandID
	EnrollmentVersion      uint64
	FactorAuthorityVersion uint64
}

// ObserveRecoveryExclusion derives the authenticated administrator's own
// recovery exclusion exactly as required-mode activation does: from the
// original cookie session's password/TOTP authentication, under the same
// fresh org:sso-enforce activation admission and recovery readiness. It takes
// no user selector, so it can never return another user's record. It changes
// nothing and records no command.
func (s *EnforcementUpdateKeyedService) ObserveRecoveryExclusion(ctx context.Context, auth EnforcementAdminRequest) (EnforcementRecoveryExclusion, error) {
	if ctx == nil || s == nil || s.activation == nil || s.activation.admin == nil || s.activation.issuer == nil ||
		!providerID(string(auth.TenantID)) || !providerID(string(auth.OrganizationID)) {
		return EnforcementRecoveryExclusion{}, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.activation.admin.maximum)
	defer cancel()
	admission, err := s.activation.admin.Observe(ctx, auth)
	if err != nil {
		return EnforcementRecoveryExclusion{}, err
	}
	if _, err := s.activation.issuer.observeEnforcementRecovery(ctx, auth, admission); err != nil {
		return EnforcementRecoveryExclusion{}, err
	}
	factor, err := admission.state.session.Session.MFAAuthentication().Bindings()
	if err != nil {
		return EnforcementRecoveryExclusion{}, sso.ErrForbidden
	}
	owner, err := newEnforcementRecoveryOwner(admission.Actor(), factor)
	if err != nil {
		return EnforcementRecoveryExclusion{}, sso.ErrForbidden
	}
	return EnforcementRecoveryExclusion{UserID: owner.user, FactorID: identity.CommandID(owner.totp),
		EnrollmentVersion: owner.enrollment, FactorAuthorityVersion: owner.authority}, nil
}
