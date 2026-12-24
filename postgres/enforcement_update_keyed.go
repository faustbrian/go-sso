package postgres

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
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

// EnforcementUpdateKeyedRequest selects only disabled-to-required with one
// explicit OIDC provider and canonical verified domain, or required-to-disabled
// with no provider and the current required revision's recorded domain, which
// must match exactly or the update fails with a conflict. Preserve the entire transition and Key across retries.
// Current password/TOTP cookie and CSRF custody are rechecked every time. The
// transport must reject mixed credentials and enforce its exact trusted Origin.
// No command ID, actor, factor or recovery exclusion can be supplied.
type EnforcementUpdateKeyedRequest struct {
	Authentication  EnforcementAdminRequest
	ExpectedVersion uint64
	Mode            sso.EnforcementMode
	Provider        sso.ProviderID
	Domain          string
	Key             identity.IdempotencyKey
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

// EnforcementUpdateKeyedResult carries the sole native receipt and, only on
// committed success, its exact historical policy successor. Neither is current
// policy or sign-in authority. Unknown outcomes carry no policy projection.
type EnforcementUpdateKeyedResult struct {
	Policy  sso.EnforcementPolicy
	Receipt identity.CommandResult
}

func (EnforcementUpdateKeyedResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.EnforcementUpdateKeyedResult(redacted)"))
}
func (EnforcementUpdateKeyedResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementUpdateKeyedResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnforcementUpdateKeyedResult) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.EnforcementUpdateKeyedResult(redacted)")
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

func validateEnforcementUpdateKeyedRequest(r EnforcementUpdateKeyedRequest) error {
	if !providerID(string(r.Authentication.TenantID)) || !providerID(string(r.Authentication.OrganizationID)) ||
		!validEnforcementDeactivationPredecessor(r.ExpectedVersion) || r.Key == (identity.IdempotencyKey{}) {
		return sso.ErrInvalidInput
	}
	domain, err := organization.CanonicalDomain(r.Domain)
	if err != nil || domain != r.Domain {
		return sso.ErrInvalidInput
	}
	switch r.Mode.Name() {
	case "required":
		if !validEnforcementActivationPredecessor(r.ExpectedVersion) || !providerID(string(r.Provider)) {
			return sso.ErrInvalidInput
		}
	case "disabled":
		if r.Provider != "" {
			return sso.ErrInvalidInput
		}
	default:
		return sso.ErrInvalidInput
	}
	return nil
}

// Update executes only the acknowledged new mapping winner through Activate or
// Deactivate. Every other matching call recovers that original native journal,
// even if no journal has appeared yet; it never creates a replacement command.
// Current fresh org:sso-enforce authority is required before lookup and receipt
// disclosure. Required-mode calls also recheck independent recovery readiness.
// Earlier caller deadlines win. No current policy is used to infer past success.
func (s *EnforcementUpdateKeyedService) Update(ctx context.Context, r EnforcementUpdateKeyedRequest) (EnforcementUpdateKeyedResult, error) {
	out, err := s.updateNative(ctx, r)
	return out, sso.EnforcementUpdateV1Error(err)
}

// updateNative is Update before its error is mapped onto the v1 variant.
func (s *EnforcementUpdateKeyedService) updateNative(ctx context.Context, r EnforcementUpdateKeyedRequest) (EnforcementUpdateKeyedResult, error) {
	var out EnforcementUpdateKeyedResult
	if ctx == nil || s == nil || s.activation == nil || s.deactivation == nil || validateEnforcementUpdateKeyedRequest(r) != nil {
		return out, sso.ErrInvalidInput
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
	intent, err := enforcementUpdateKeyedIntent(r, s.activation.policyID, s.config.KeyReference)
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
	if owner.candidate == original {
		if required {
			var result EnforcementActivationResult
			var targets []enforcementActivationTarget
			if targets, err = nativeEnforcementTargets(r.Domain, r.Provider); err == nil {
				result, err = s.activation.activate(ctx, EnforcementActivationRequest{Authentication: r.Authentication, CommandID: original.CommandID, ExpectedVersion: r.ExpectedVersion},
					targets, original.CorrelationID, enforcementV1Declaration{})
			}
			out.Receipt = result.Receipt
		} else {
			var result EnforcementDeactivationResult
			result, err = s.deactivation.deactivate(ctx, EnforcementDeactivationRequest{Authentication: r.Authentication, CommandID: original.CommandID, ExpectedVersion: r.ExpectedVersion, VerifiedDomains: []string{r.Domain}}, original.CorrelationID, enforcementV1Declaration{})
			out.Receipt = result.Receipt
		}
	} else {
		query := providerRecovery(original)
		caller = s.decision(r, admission.Actor(), "identity.user", string(admission.Actor()))
		out.Receipt, err = coordinator.RecoverPreparedFeatureCommand(ctx, query, caller, feature, owner)
	}
	if out.Receipt.Binding.CommandID == "" {
		if err == nil {
			return out, sso.ErrUnavailable
		}
		return out, providerError(ctx, err)
	}
	if _, disclosureErr := s.observe(ctx, r, required); disclosureErr != nil {
		return EnforcementUpdateKeyedResult{}, disclosureErr
	}
	return enforcementUpdateKeyedResult(r, original, out.Receipt, providerError(ctx, err))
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

func enforcementUpdateKeyedResult(r EnforcementUpdateKeyedRequest, original identity.CommandBinding, receipt identity.CommandResult, operationErr error) (EnforcementUpdateKeyedResult, error) {
	if receipt.Binding != original || receipt.Validate() != nil {
		return EnforcementUpdateKeyedResult{}, sso.ErrUnavailable
	}
	out := EnforcementUpdateKeyedResult{Receipt: receipt}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, operationErr
	}
	if receipt.Feature == nil || receipt.Feature.Operation != enforcementAdminUpdate || receipt.Feature.BeforeVersion != r.ExpectedVersion || receipt.Feature.AfterVersion != r.ExpectedVersion+1 || receipt.AuditEventID == "" {
		return EnforcementUpdateKeyedResult{}, sso.ErrUnavailable
	}
	if operationErr != nil {
		return out, operationErr
	}
	policy, err := sso.NewEnforcementPolicy(sso.EnforcementPolicySpec{TenantID: receipt.Binding.TenantID, OrganizationID: organization.ID(receipt.Binding.RecordID), Version: receipt.Feature.AfterVersion, Mode: r.Mode})
	if err != nil {
		return EnforcementUpdateKeyedResult{}, sso.ErrUnavailable
	}
	out.Policy = policy
	return out, nil
}
