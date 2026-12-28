package postgres

import (
	"context"
	"fmt"
	"maps"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// DirectorySyncSCIMDeletionAcknowledgementConfig selects one signing key and
// retains the keys needed to verify original proofs on replay. Map keys must
// be the corresponding evidence-key versions. Use dedicated SSO consumer keys.
type DirectorySyncSCIMDeletionAcknowledgementConfig struct {
	CurrentKeyVersion uint32
	Keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (DirectorySyncSCIMDeletionAcknowledgementConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.DirectorySyncSCIMDeletionAcknowledgementConfig(redacted)"))
}

func (DirectorySyncSCIMDeletionAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectorySyncSCIMDeletionAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// DirectorySyncSCIMDeletionAcknowledgement is an SSO-owned durable retirement
// proof, not evidence that SCIM closed its connection or other consumers ran.
type DirectorySyncSCIMDeletionAcknowledgement struct {
	CommandID       identity.CommandID
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// WithSCIMDeletionAcknowledgements returns a selected copy. Install
// DirectorySyncSourceRetirementMigrationSource before dispatching work. This
// does not authenticate a caller, lock a source, or create a checkpoint.
func (s *DirectorySyncService) WithSCIMDeletionAcknowledgements(c DirectorySyncSCIMDeletionAcknowledgementConfig) (*DirectorySyncService, error) {
	if s == nil || s.provider == nil || s.provider.pool == nil || s.authority == nil ||
		c.CurrentKeyVersion == 0 || len(c.Keys) > 64 || c.Keys[c.CurrentKeyVersion] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return nil, sso.ErrInvalidInput
	}
	if source, ok := s.scimSource.(*scimpostgres.ManagedDirectoryStartSource); !ok || source == nil {
		return nil, sso.ErrInvalidInput
	}
	for version, key := range c.Keys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, sso.ErrInvalidInput
		}
	}
	selected := *s
	c.Keys = maps.Clone(c.Keys)
	selected.scimDeletionAcknowledgements = &c
	return &selected, nil
}

// AcknowledgeSCIMDeletionDirectorySource permanently retires one selected
// managed source once its pending SCIM deletion is admitted and no SSO work
// remains open. It requires a fresh SSO administrator and one idempotency key.
// Retirement, signed evidence, success audit and lifecycle event share the
// native command transaction. Keep the same scope and key across retries; the
// original proof is returned without resealing. No provisioning bearer is used.
func (s *DirectorySyncService) AcknowledgeSCIMDeletionDirectorySource(ctx context.Context,
	deletion scimpostgres.ConnectionDeletionBulkScope, key identity.IdempotencyKey,
) (DirectorySyncSCIMDeletionAcknowledgement, error) {
	var zero DirectorySyncSCIMDeletionAcknowledgement
	if ctx == nil || s == nil || s.provider == nil || s.scimDeletionAcknowledgements == nil || key == (identity.IdempotencyKey{}) {
		return zero, sso.ErrInvalidInput
	}
	source, selected := s.scimSource.(*scimpostgres.ManagedDirectoryStartSource)
	if !selected || source == nil {
		return zero, sso.ErrInvalidInput
	}
	p := s.provider
	c := deletion.Connection
	if c.TenantID != p.authentication.TenantID || string(c.OrganizationID) != p.updateOrganization || string(c.ProviderConnectionID) != s.connection {
		return zero, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	admin, err := p.admitFreshProviderWrite(ctx, s.authority.ObserveDirectorySyncAuthorization)
	if err != nil {
		return zero, err
	}
	fields, err := source.PendingDeletionFields(deletion)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	phase := &directorySCIMDeletionAcknowledgementPhase{service: s, source: source, deletion: deletion, admin: admin}
	completion, err := phase.run(ctx, key, fields)
	// The coordinator's dirty transport failure is not a definitive refusal.
	// Its typed outcome retains the command identity even when the error itself
	// is only unavailable or the caller's original deadline expired.
	if completion.Outcome == identity.CommitOutcomeUnknown && completion.Binding == phase.binding && phase.binding.CommandID != "" {
		return zero, identity.UnknownCommitError{CommandID: phase.binding.CommandID}
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	want := identity.FeatureReceipt{Operation: directorySCIMDeletionAcknowledgementOperation(), AfterVersion: 1}
	if completion.Validate() != nil || completion.Outcome != identity.CommitOutcomeCommitted ||
		completion.Binding != phase.binding || completion.Feature == nil || *completion.Feature != want {
		return zero, sso.ErrUnavailable
	}
	rows, err := p.pool.Raw().Query(ctx, directoryRetirementProofSQL, phase.proofArgs()...)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	proof, present, err := phase.readProof(rows)
	if err != nil || !present || proof.CommandID != completion.Binding.CommandID {
		return zero, providerError(ctx, identity.UnknownCommitError{CommandID: phase.binding.CommandID})
	}
	if _, err := p.admitFreshProviderWrite(ctx, s.authority.ObserveDirectorySyncAuthorization); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return proof, nil
}

func (p *directorySCIMDeletionAcknowledgementPhase) run(ctx context.Context, key identity.IdempotencyKey, fields []identity.FeatureField) (identity.CommandResult, error) {
	var zero identity.CommandResult
	s := p.service.provider
	session, err := p.admin.session.Session.Bindings()
	if err != nil {
		return zero, sso.ErrForbidden
	}
	coordinator, registry, err := p.service.adminCoordinator(p)
	if err != nil {
		return zero, err
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return zero, sso.ErrInvalidInput
	}
	op := directorySCIMDeletionAcknowledgementOperation()
	scope := kernel.RequestKeyScope{TenantID: s.authentication.TenantID, ActorID: identity.ActorID(session.UserID),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	admitted, err := coordinator.ResolveRequestKey(ctx, scope, key, intent, s.kernelDecisionFor(session.UserID, "identity.request-admission", op.OperationID, op.OperationID))
	if err != nil {
		return zero, err
	}
	p.binding = identity.CommandBinding{CommandID: admitted.CommandID, TenantID: scope.TenantID, UserID: session.UserID,
		ActorID: scope.ActorID, ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID,
		SchemaVersion: op.SchemaVersion, RecordID: p.service.connection, CorrelationID: string(admitted.CommandID),
		PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion}
	query := providerRecovery(p.binding)
	caller := s.kernelDecisionFor(session.UserID, "identity.user", string(session.UserID), op.OperationID)
	observed, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return zero, err
	}
	if observed.Validate() != nil {
		return zero, sso.ErrUnavailable
	}
	if !observed.Absent {
		if observed.Record.Binding != p.binding {
			return zero, sso.ErrForbidden
		}
		return coordinator.RecoverFeatureCommand(ctx, query, caller)
	}
	sessionFields, err := sessionpg.OriginalSessionFields(p.admin.session.Session)
	if err != nil {
		return zero, sso.ErrForbidden
	}
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op,
		Fields: append(sessionFields, fields...)}, s.authentication.Bearer)
	if err != nil {
		return zero, sso.ErrInvalidInput
	}
	p.command, p.counter, err = s.config.Counters.PrepareCommandCounters(command,
		risk.Subject{Actor: string(p.binding.ActorID), Resource: p.binding.RecordID, Network: s.network}, p.admin.verified)
	if err != nil {
		return zero, err
	}
	plan, err := directoryAdminPlan(registry, p.binding, p.registration(), p.lifecycle(), p.counter, p.admin.verified)
	if err != nil {
		return zero, err
	}
	result, owned, err := executeProviderFeatureCommand(ctx, coordinator, p.binding, p.command, plan)
	if !owned && result.Binding.CommandID != "" {
		return coordinator.RecoverFeatureCommand(ctx, query, caller)
	}
	return result, err
}
