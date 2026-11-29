package postgres

import (
	"context"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
)

var emergencyDisableOperation = identity.FeatureOperation{
	Owner: "sso", OperationID: "identity.sso.enforcement.disable", SchemaID: "identity.sso.enforcement.disable.native-v1",
	SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
	VersionPolicy: identity.FeatureVersionSequential,
}

var emergencyDisableContributor = kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.enforcement.disable", Version: 1}

type emergencyDisablePhase struct {
	owner     *BreakGlassConsumeService
	request   EmergencyEnforcementDisableRequest
	admission emergencyDisableAdmission
	command   identity.Command
	lifecycle kernel.LifecyclePlan
}

func (*emergencyDisablePhase) Descriptor() kernel.ContributorDescriptor {
	return emergencyDisableContributor
}

func (*emergencyDisablePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{emergencyDisableOperation}
}

func (p *emergencyDisablePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: emergencyDisableOperation}
	if p.owner == nil || p.command != command || plan.SubjectType != "organization" ||
		plan.Feature == nil || *plan.Feature != registration || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle ||
		!validEmergencyDisableLifecycle(p.lifecycle) {
		return identity.ForbiddenError{}
	}
	return nil
}

func validEmergencyDisableLifecycle(lifecycle kernel.LifecyclePlan) bool {
	return lifecycle.EventType == enforcementActivationEvent && lifecycle.BeforeVersion > 0 &&
		emergencyDisableOperation.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) == nil
}

func (p *emergencyDisablePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	b, err := p.requireCredential(ctx, w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Mutate the exact policy row first, then lock the original recovery
	// record. A failure at either owner rolls both operations back.
	count, err := w.Exec(ctx, emergencyDisablePolicySQL, string(b.TenantID), b.RecordID,
		strconv.FormatUint(p.lifecycle.BeforeVersion, 10), strconv.FormatUint(p.lifecycle.AfterVersion, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := sessionpg.UseSSORecoverySession(ctx, w, p.owner.config.Repository, p.admission.original, b.CommandID); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: emergencyDisableOperation, BeforeVersion: p.lifecycle.BeforeVersion, AfterVersion: p.lifecycle.AfterVersion}, nil
}

func (p *emergencyDisablePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	b, err := p.requireCredential(ctx, w, command)
	if err != nil {
		return err
	}
	usedAt, err := sessionpg.CheckSSORecoverySessionUse(ctx, w, p.owner.config.Repository, p.admission.original, b.CommandID)
	if err != nil {
		return err
	}
	if err := requireEmergencyDisabledRecord(ctx, w, b, p.lifecycle.AfterVersion); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if now.Before(usedAt) || requireEmergencyRecoveryCredential(now, p.request, p.admission.original, p.owner.config.RecoveryLookupKey, p.owner.config.RecoveryCSRFKey) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *emergencyDisablePhase) requireCredential(ctx context.Context, w kernel.Work, command identity.Command) (identity.CommandBinding, error) {
	if ctx == nil || p.owner == nil || p.command != command || !validEmergencyDisableLifecycle(p.lifecycle) {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return identity.CommandBinding{}, err
	}
	b, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || registration.Operation != emergencyDisableOperation || registration.Contributor != p.Descriptor() || lifecycle != p.lifecycle ||
		b.TenantID != p.request.TenantID || b.RecordID != string(p.request.OrganizationID) || b.CommandID != p.request.CommandID ||
		b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) || b.UserID != p.admission.recipient.User.ID ||
		p.request.ExpectedVersion != lifecycle.BeforeVersion || p.request.Origin != p.owner.config.Origin {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if err := w.RequireActiveUserStatus(ctx, p, p.admission.recipient); err != nil {
		return identity.CommandBinding{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	if requireEmergencyRecoveryCredential(now, p.request, p.admission.original, p.owner.config.RecoveryLookupKey, p.owner.config.RecoveryCSRFKey) != nil {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	return b, nil
}

// The required revision and restricted session use share the coordinator's
// transaction. There is no separate participant outcome to reconcile.
func (*emergencyDisablePhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryNotCommitted, nil
}

const emergencyDisablePolicySQL = `UPDATE sso_providers.enforcement_policies
 SET version=$4::numeric,mode='disabled',recovery_user_id=NULL,recovery_totp_id=NULL,
 recovery_totp_version=NULL,recovery_factor_authority_version=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND mode='required'`

const emergencyDisabledRecordSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.enforcement_policies
 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND mode='disabled'
 AND recovery_user_id IS NULL AND recovery_totp_id IS NULL AND recovery_totp_version IS NULL AND recovery_factor_authority_version IS NULL)`

func requireEmergencyDisabledRecord(ctx context.Context, w kernel.Work, b identity.CommandBinding, version uint64) error {
	rows, err := w.Query(ctx, emergencyDisabledRecordSQL, string(b.TenantID), b.RecordID, strconv.FormatUint(version, 10))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.UnavailableError{}
	}
	var disabled bool
	if err := rows.Scan(&disabled); err != nil {
		return err
	}
	if rows.Next() || !disabled {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

// EmergencyDisableEnforcement consumes one original restricted recovery
// session to disable its same organization and exact current policy revision.
// It yields only the durable command receipt, never an ordinary session or
// generic administration authority. Retry unknown outcomes by original ID.
func (s *BreakGlassConsumeService) EmergencyDisableEnforcement(ctx context.Context, request EmergencyEnforcementDisableRequest) (identity.CommandResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	a, err := s.observeEmergencyDisable(ctx, request)
	if err != nil {
		return identity.CommandResult{}, err
	}
	actor := a.recipient.User.ID
	b := identity.CommandBinding{CommandID: request.CommandID, TenantID: request.TenantID, UserID: actor, ActorID: identity.ActorID(actor),
		ActorKind: authorization.SubjectUser, RecordID: string(request.OrganizationID), OperationID: emergencyDisableOperation.OperationID,
		SchemaID: emergencyDisableOperation.SchemaID, SchemaVersion: emergencyDisableOperation.SchemaVersion,
		PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion, CorrelationID: string(request.CommandID)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: emergencyDisableOperation, Fields: []identity.FeatureField{
		{Name: "sso.enforcement.disable.session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(request.SessionID)}},
		{Name: "sso.enforcement.disable.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: request.ExpectedVersion}},
	}})
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	phase := &emergencyDisablePhase{owner: s, request: request, command: command, admission: a,
		lifecycle: kernel.LifecyclePlan{EventType: enforcementActivationEvent, BeforeVersion: request.ExpectedVersion, AfterVersion: request.ExpectedVersion + 1}}
	coordinator, registry, err := newEnforcementMutationCoordinator(s.pool, s.directory, phase, s.config.Coordinator)
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	return commitEnforcementMutation(ctx, coordinator, registry, b, command, kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: emergencyDisableOperation}, phase.lifecycle,
		s.config.Coordinator.QueryPolicy.Clock.Now())
}

// RecoverEmergencyDisable reads only the exact original durable receipt under
// the configured authenticated query policy; it never reuses the credential.
func (s *BreakGlassConsumeService) RecoverEmergencyDisable(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	if query.OperationID != emergencyDisableOperation.OperationID || query.ActorKind != authorization.SubjectUser || query.ActorID != identity.ActorID(query.UserID) ||
		!providerID(string(query.UserID)) || !providerID(query.RecordID) || query.AnonymousFlowID != "" || query.LinkMode != 0 {
		return identity.CommandResult{}, sso.ErrForbidden
	}
	coordinator, _, err := newEnforcementMutationCoordinator(s.pool, s.directory, &emergencyDisablePhase{}, s.config.Coordinator)
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	result, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
	return result, providerError(ctx, err)
}
