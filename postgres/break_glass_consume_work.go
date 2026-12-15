package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
)

type breakGlassConsumePhase struct {
	owner         *BreakGlassConsumeService
	registered    kernel.SSOBreakGlassConsumptionContributor
	command       identity.Command
	binding       identity.CommandBinding
	intent        kernel.SSOBreakGlassConsumeIntent
	proof         kernel.CapabilityPlan
	grantIssuedAt time.Time
	flow          session.PreAuthTransaction
	original      session.SSORecoveryPreAuthTransactionSpec
	cookie        session.Token
	key           session.DigestKey
	recipient     identity.UserStatusRecord
	token         session.Token
	csrf          session.CSRFToken
	effect        kernel.SSOBreakGlassRecoveryEffect
}

// Kernel Work and RecoveryWork check the exact registered pointer, not only
// its descriptor. Canonical custody wraps this same native phase; ordinary
// consumption continues to register the phase itself.
func (p *breakGlassConsumePhase) participant() kernel.SSOBreakGlassConsumptionContributor {
	if p.registered != nil {
		return p.registered
	}
	return p
}

func (*breakGlassConsumePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSOBreakGlassConsumeDescriptor()
}

func (*breakGlassConsumePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSOBreakGlassConsumeOperation()}
}

func (p *breakGlassConsumePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p.owner == nil || c != p.command || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() ||
		plan.Feature.Operation != kernel.SSOBreakGlassConsumeOperation() || plan.SubjectType != "organization" || plan.Lifecycle != nil ||
		plan.SSOBreakGlassConsumption == nil || *plan.SSOBreakGlassConsumption != p.intent ||
		plan.SSOBreakGlassPolicyVersion != p.intent.PolicyVersion || plan.Capability == nil || *plan.Capability != p.proof {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *breakGlassConsumePhase) ValidateSSOBreakGlassConsumption(c identity.Command, proof kernel.CapabilityPlan) error {
	if p.owner == nil || c != p.command || proof != p.proof || proof.CapabilityID != p.intent.CapabilityID {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *breakGlassConsumePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if _, err := p.requireCurrent(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	reserved, err := w.SSOBreakGlassRecoveryReservation(p.participant())
	if err != nil || reserved.Command != p.binding || reserved.Plan != p.proof {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	config := p.owner.config
	if err := sessionpg.ConsumeSSORecoveryPreAuth(ctx, w, config.Repository, p.flow,
		sessionpg.PreAuthUse{Command: reserved.Command, Fingerprint: reserved.Fingerprint, Generation: reserved.Generation},
		p.original.Scope, config.Origin, p.cookie, p.key); err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	preAuthExpires := p.original.Transaction.Binding.ExpiresAt
	expires := breakGlassRecoveryExpiry(now, preAuthExpires, p.proof.ExpiresAt)
	if !now.Before(expires) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	lookup, err := p.token.Digest(config.RecoveryLookupKey, string(p.binding.TenantID))
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	csrf, err := p.csrf.Digest(config.RecoveryCSRFKey, session.CSRFBinding{TenantID: p.binding.TenantID, SessionID: string(p.intent.SessionID), SessionVersion: 1})
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	record, err := session.NewSSORecoverySession(session.SSORecoverySessionSpec{
		TenantID: p.binding.TenantID, OrganizationID: p.binding.RecordID, RecipientID: p.binding.UserID,
		SessionID: p.intent.SessionID, ConsumeCommandID: p.binding.CommandID, PreAuthID: p.intent.PreAuthID,
		CapabilityID: p.intent.CapabilityID, Origin: config.Origin, Audience: breakGlassRecoveryAudience,
		PolicyVersion: p.intent.PolicyVersion, IssuedAt: now, ExpiresAt: expires, PreAuthExpiresAt: preAuthExpires,
		CapabilityExpiresAt: p.proof.ExpiresAt, Lookup: lookup, CSRF: csrf,
	})
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	if err := sessionpg.InsertSSORecoverySession(ctx, w, config.Repository, record); err != nil {
		return identity.FeatureReceipt{}, err
	}
	effect := kernel.SSOBreakGlassRecoveryEffect{SessionID: p.intent.SessionID, PreAuthID: p.intent.PreAuthID,
		IssuanceCommand: p.intent.IssuanceCommandID, CapabilityID: p.intent.CapabilityID, PolicyVersion: p.intent.PolicyVersion,
		IssuedAt: now, ExpiresAt: expires, PreAuthExpiresAt: preAuthExpires}
	if err := w.StageSSOBreakGlassRecoveryEffect(ctx, p.participant(), c, effect); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.effect = effect
	return identity.FeatureReceipt{Operation: kernel.SSOBreakGlassConsumeOperation(), BeforeVersion: p.intent.PolicyVersion, AfterVersion: p.intent.PolicyVersion}, nil
}

func (p *breakGlassConsumePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	now, err := p.requireCurrent(ctx, w, c)
	if err != nil {
		return err
	}
	if p.effect.SessionID != p.intent.SessionID || now.Before(p.effect.IssuedAt) || !now.Before(p.effect.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *breakGlassConsumePhase) requireCurrent(ctx context.Context, w kernel.Work, c identity.Command) (time.Time, error) {
	if c != p.command || p.owner == nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p.participant(), c); err != nil {
		return time.Time{}, err
	}
	if err := w.RequireActiveUserStatus(ctx, p.participant(), p.recipient); err != nil {
		return time.Time{}, err
	}
	// Issue and use lock the same original organization policy record. Neither
	// operation mutates its revision; both must lose to a different revision.
	if err := requireBreakGlassIssuePolicy(ctx, w, p.binding, p.intent.PolicyVersion); err != nil {
		return time.Time{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	flow := p.original.Transaction.Binding
	if now.Before(p.grantIssuedAt) || now.Before(flow.IssuedAt) || !now.Before(p.proof.ExpiresAt) || !now.Before(flow.ExpiresAt) {
		return time.Time{}, identity.ForbiddenError{}
	}
	return now, nil
}

func breakGlassRecoveryExpiry(now, flow, proof time.Time) time.Time {
	expires := now.Add(5 * time.Minute)
	if flow.Before(expires) {
		expires = flow
	}
	if proof.Before(expires) {
		expires = proof
	}
	return expires
}

// The original restricted record is immutable. On a pending command, finding
// it reports atomicity conflict to the coordinator; it is never a new receipt.
func (p *breakGlassConsumePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, original, err := w.SSOBreakGlassRecoveryIntent(p.participant())
	if err != nil || p.owner == nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	record, err := sessionpg.ReadSSORecoverySession(ctx, w, p.owner.config.Repository, b.TenantID, original.SessionID)
	var missing identity.ForbiddenError
	if errors.As(err, &missing) {
		return kernel.RecoveryNotCommitted, nil
	}
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	s, err := record.Bindings()
	if err != nil || s.TenantID != b.TenantID || s.OrganizationID != b.RecordID || s.RecipientID != b.UserID ||
		s.SessionID != original.SessionID || s.ConsumeCommandID != b.CommandID || s.PreAuthID != original.PreAuthID ||
		s.CapabilityID != original.CapabilityID || s.PolicyVersion != original.PolicyVersion || s.Audience != breakGlassRecoveryAudience {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (s *BreakGlassConsumeService) consumeCoordinator(phase kernel.SSOBreakGlassConsumptionContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, audits, phase, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config.Coordinator)
	return coordinator, registry, err
}

func (s *BreakGlassConsumeService) commitBreakGlassConsume(ctx context.Context, phase *breakGlassConsumePhase) (identity.CommandResult, error) {
	coordinator, registry, err := s.consumeCoordinator(phase.participant())
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	b, op := phase.binding, kernel.SSOBreakGlassConsumeOperation()
	digest, err := breakGlassConsumeAuditDigest(b, op, phase.grantIssuedAt, phase.intent.PolicyVersion)
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	plan, err := coordinator.PrepareCommandPlan(b, phase.command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), SubjectType: "organization", Feature: &kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: op},
		Capability: &phase.proof, SSOBreakGlassConsumption: &phase.intent, SSOBreakGlassPolicyVersion: phase.intent.PolicyVersion,
		Audits: []kernel.AuditPlan{{EventType: breakGlassConsumeAudit, SchemaVersion: 1, RetentionClass: "protected",
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, BindingDigest: digest}},
	})
	if err != nil {
		return identity.CommandResult{}, providerError(ctx, err)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, phase.command, plan)
	if err != nil {
		return result, providerError(ctx, err)
	}
	if reservation == (kernel.Reservation{}) {
		return result, sso.ErrConflict
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return result, providerError(ctx, err)
	}
	result, err = coordinator.ApplyFeature(ctx, work, phase.command)
	if err != nil {
		result, err = coordinator.Abort(work, err)
	} else {
		result, err = coordinator.Commit(work, result)
	}
	return result, providerError(ctx, err)
}

func breakGlassConsumeAuditDigest(b identity.CommandBinding, op identity.FeatureOperation, at time.Time, revision uint64) ([32]byte, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return [32]byte{}, err
	}
	version := strconv.FormatUint(revision, 10)
	record, err := builder.Build(audit.RecordInput{OccurredAt: at, Action: breakGlassConsumeAudit,
		Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID,
			"aggregate.before_version": version, "aggregate.after_version": version, "retention.class": "protected"}})
	if err != nil {
		return [32]byte{}, err
	}
	return kernel.FeatureAuditBindingDigest(b, op, "organization", record)
}

// RecoverBreakGlassConsume reads only the original receipt through configured
// query authorization for the service actor. It does not recreate or reveal a
// recovery credential, and cannot start another transaction to redeem a grant.
func (s *BreakGlassConsumeService) RecoverBreakGlassConsume(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.directory == nil || ctx == nil {
		return identity.CommandResult{}, sso.ErrInvalidInput
	}
	if q.OperationID != kernel.SSOBreakGlassConsumeOperation().OperationID || q.ActorID != s.config.ActorID ||
		q.ActorKind != authorization.SubjectServiceAccount || q.UserID == "" || !providerID(q.RecordID) ||
		q.AnonymousFlowID != "" || q.LinkMode != 0 {
		return identity.CommandResult{}, sso.ErrForbidden
	}
	ctx, stop := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer stop()
	coordinator, _, err := s.consumeCoordinator(&breakGlassConsumePhase{owner: s})
	if err != nil {
		return identity.CommandResult{}, sso.ErrUnavailable
	}
	result, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	return result, providerError(ctx, err)
}
