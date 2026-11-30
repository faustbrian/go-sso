package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func directorySyncSCIMDeletionGroupOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion",
		SchemaID: "sso-directory-sync-scim-deletion-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

type directorySCIMDeletionGroupPhase struct {
	service *DirectorySyncService
	source  *scimpostgres.ManagedDirectoryStartSource
	admin   providerAdmission
	request DirectorySyncSCIMDeletionGroupRequest
	child   kernel.SSODirectoryDeletionCommittedGroupChildScope
	before  DirectorySyncGeneration
	binding identity.CommandBinding
	command identity.Command
	counter kernel.CommandCounterPlan
}

func (*directorySCIMDeletionGroupPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion", Version: 1}
}

func (*directorySCIMDeletionGroupPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{directorySyncSCIMDeletionGroupOperation()}
}

func (p *directorySCIMDeletionGroupPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Operation: directorySyncSCIMDeletionGroupOperation(), Contributor: p.Descriptor()}
}

func (p *directorySCIMDeletionGroupPhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_reconciled.v1",
		BeforeVersion: p.request.ExpectedVersion, AfterVersion: p.request.ExpectedVersion + 1}
}

func (p *directorySCIMDeletionGroupPhase) execute(ctx context.Context, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry,
	fields []identity.FeatureField,
) (identity.CommandResult, bool, error) {
	var zero identity.CommandResult
	s := p.service.provider
	session, err := sessionpg.OriginalSessionFields(p.admin.session.Session)
	if err != nil {
		return zero, false, sso.ErrForbidden
	}
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding,
		Operation: directorySyncSCIMDeletionGroupOperation(), Fields: append(session, fields...)}, s.authentication.Bearer)
	if err != nil {
		return zero, false, sso.ErrInvalidInput
	}
	p.command, p.counter, err = s.config.Counters.PrepareCommandCounters(command,
		risk.Subject{Actor: string(p.binding.ActorID), Resource: p.binding.RecordID, Network: s.network}, p.admin.verified)
	if err != nil {
		return zero, false, err
	}
	plan, err := directoryAdminPlan(registry, p.binding, p.registration(), p.lifecycle(), p.counter, p.admin.verified)
	if err != nil {
		return zero, false, err
	}
	return executeProviderFeatureCommand(ctx, coordinator, p.binding, p.command, plan)
}

func (p *directorySCIMDeletionGroupPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	spec, ok := c.Feature()
	if !ok || c != p.command || spec.Binding != p.binding || spec.Operation != directorySyncSCIMDeletionGroupOperation() ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() ||
		plan.SubjectType != "directory_sync" || plan.CommandCounters == nil || *plan.CommandCounters != p.counter ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != spec.Operation.OperationID || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySCIMDeletionGroupPhase) proveSuccessor(ctx context.Context, w kernel.Work, c identity.Command) ([32]byte, error) {
	var zero [32]byte
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return zero, err
	}
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.provider.config, p.admin, p.binding, true); err != nil {
		return zero, err
	}
	// Acquire the SCIM connection fence before modifying the SSO generation,
	// the same ordering as the original direct Group writer.
	if err := p.source.RequirePendingDeletion(ctx, w, p, c, p.request.Deletion); err != nil {
		return zero, err
	}
	committed, err := w.SSODirectoryDeletionCommittedGroupChild(ctx, p, c, p.child)
	if err != nil {
		return zero, err
	}
	result, err := sso.NewDirectoryApplyResult(p.request.Batch, []sso.Completion{committed})
	if err != nil || result.Checkpoint == zero {
		return zero, identity.UnavailableError{}
	}
	return result.Checkpoint, nil
}

// The exact held generation, rather than a provisioning credential or a
// current mapping projection, owns cursor settlement. Unlike normal advance,
// managed deletion can only close the generation, never resume it.
const directoryReconcileSCIMDeletionGroupSQL = `UPDATE sso_providers.directory_sync_generations
 SET state='canceled',checkpoint=$11,pending_batch=NULL,version=version+1,read_count=read_count+1,applied_count=applied_count+1
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND pending_batch=$10 AND version=$12::numeric
 AND state IN ('reconciling','canceling') AND version<18446744073709551615 AND read_count<18446744073709551615`

func (p *directorySCIMDeletionGroupPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	successor, err := p.proveSuccessor(ctx, w, c)
	if err != nil {
		return zero, err
	}
	updated, err := w.Exec(ctx, directoryReconcileSCIMDeletionGroupSQL, p.updateArgs(successor)...)
	if err != nil {
		return zero, err
	}
	if updated != 1 {
		return zero, identity.ConflictError{}
	}
	transition := p.lifecycle()
	return identity.FeatureReceipt{Operation: directorySyncSCIMDeletionGroupOperation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *directorySCIMDeletionGroupPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	successor, err := p.proveSuccessor(ctx, w, c)
	if err != nil {
		return err
	}
	b := p.request.Batch
	rows, err := w.Query(ctx, directoryGenerationReadSQL, p.binding.RecordID, string(b.TenantID), string(b.OrganizationID), b.ConnectionID)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		return identity.UnavailableError{}
	}
	after, err := scanDirectoryGeneration(p.request.GenerationID, rows.Scan)
	if err != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	want := p.before
	want.State, want.Version, want.Checkpoint = DirectorySyncCanceled, p.lifecycle().AfterVersion, successor
	want.ReadCount++
	want.AppliedCount++
	if after.current != want {
		return identity.ConflictError{}
	}
	return nil
}

func (p *directorySCIMDeletionGroupPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || feature != p.registration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// Cursor, audit, outbox and the administrator receipt share one Work. An
	// expired, locked pending administrator journal proves that Work did not
	// commit; this does not decide the earlier provisioning command's outcome.
	return kernel.RecoveryNotCommitted, nil
}
