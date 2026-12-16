package postgres

import (
	"context"
	"errors"
	"math"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

// The prepared custody is borrowed from the retained original terminal, never
// from a new source observation. The kernel owns this participant's transaction.
type directorySourcePassFinishPhase struct {
	service   *DirectoryGroupSyncService
	key       directorySourcePassGeneration
	frontier  directorySourcePassFrontier
	custody   scimpostgres.DirectorySourcePassFinishCustody
	admission directoryEdgeAdmission
	binding   identity.CommandBinding
	command   identity.Command
}

func (*directorySourcePassFinishPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSODirectorySyncSourcePassFinishRegistration().Contributor
}

func (*directorySourcePassFinishPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.SSODirectorySyncSourcePassFinishOperation()}
}

func (*directorySourcePassFinishPhase) registration() kernel.FeatureRegistration {
	return kernel.SSODirectorySyncSourcePassFinishRegistration()
}

func (p *directorySourcePassFinishPhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: directorySourcePassFinishEvent,
		BeforeVersion: p.key.generation.Version, AfterVersion: p.key.generation.Version + 1}
}

func (p *directorySourcePassFinishPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	spec, ok := c.Feature()
	if !ok || c != p.command || spec.Binding != p.binding || spec.Operation != p.registration().Operation ||
		p.binding.UserID != "" || p.binding.AnonymousFlowID != "" || p.binding.ActorKind != authorization.SubjectServiceAccount ||
		p.binding.RecordID != string(p.key.generation.ID) || p.key.generation.Version == 0 || p.key.generation.Version == math.MaxUint64 ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() ||
		plan.SubjectType != directorySourcePassSubject || plan.CommandCounters != nil || len(plan.Audits) != 1 {
		return identity.ForbiddenError{}
	}
	audit := plan.Audits[0]
	if audit.EventType != spec.Operation.OperationID || audit.SchemaVersion != 1 || !audit.Required || audit.RequiredRecordCount != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

// The UNIQUE generation_id index bounds both selectors to one row. The terminal
// check deliberately selects the successor rather than reusing the running-only
// frontier reader, which would reject the provisional finish in this same Work.
const directorySourcePassFinishProjectionSQL = directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$10::numeric
 AND pending_batch IS NULL AND pending_original IS NULL
 AND source_pass_connection_version=$11::numeric AND source_pass_epoch=$12::numeric
 AND source_pass_valid_until=$13 AND clock_timestamp()<$13
 AND source_pass_phase='inventory-exhausted' AND source_pass_cursor IS NULL AND source_pass_terminal=$14
 AND read_count=$15::numeric AND applied_count=$16::numeric AND rejected_count=$17::numeric`

const directorySourcePassFinishLockSQL = `SELECT true FROM sso_providers.directory_sync_generations
 WHERE ` + directorySourcePassFinishProjectionSQL + ` AND state='running' AND version<18446744073709551615 FOR UPDATE`

const directorySourcePassFinishUpdateSQL = `UPDATE sso_providers.directory_sync_generations SET state='finished',version=version+1
 WHERE ` + directorySourcePassFinishProjectionSQL + ` AND state='running' AND version<18446744073709551615`

const directorySourcePassFinishSuccessorSQL = `SELECT true FROM sso_providers.directory_sync_generations
 WHERE ` + directorySourcePassFinishProjectionSQL + ` AND state='finished' FOR UPDATE`

func (p *directorySourcePassFinishPhase) projectionArgs(version uint64) []any {
	args := p.key.arguments()
	args[9] = strconv.FormatUint(version, 10)
	g, f := p.key.generation, p.frontier
	return append(args, strconv.FormatUint(f.connectionVersion, 10), strconv.FormatUint(f.epoch, 10), f.validUntil, f.terminal,
		strconv.FormatUint(g.ReadCount, 10), strconv.FormatUint(g.AppliedCount, 10), strconv.FormatUint(g.RejectedCount, 10))
}

func (p *directorySourcePassFinishPhase) requireWorkScope(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || registration != p.registration() || lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	g, scope := p.key.generation, p.key.scope
	if p.service == nil || p.service.config.Source == nil || binding.TenantID != scope.TenantID ||
		binding.RecordID != string(g.ID) || binding.UserID != "" || binding.AnonymousFlowID != "" ||
		binding.ActorKind != authorization.SubjectServiceAccount || g.State != DirectorySyncRunning || g.Mode != DirectorySyncApply ||
		g.Version == 0 || g.Version == math.MaxUint64 || string(g.Provider) != scope.ProviderID ||
		g.AppliedCount > g.ReadCount || g.RejectedCount > g.ReadCount-g.AppliedCount ||
		p.frontier.phase != directorySourcePassInventoryExhausted || len(p.frontier.cursor) != 0 {
		return identity.ForbiddenError{}
	}
	s := p.service
	if scope.TenantID != s.scope.TenantID || string(scope.OrganizationID) != string(s.scope.OrganizationID) ||
		scope.ConnectionID != s.scope.ConnectionID || binding.PolicyID != s.scope.PolicyID || binding.PolicyVersion != s.scope.PolicyVersion ||
		p.admission.scope.TenantID != authorization.TenantID(binding.TenantID) ||
		p.admission.scope.PolicyNamespace != s.config.AuthorityNamespace ||
		p.admission.scope.SubjectID != authorization.SubjectID(binding.ActorID) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourcePassFinishPhase) requireCurrentAuthority(ctx context.Context, w kernel.Work) error {
	if err := authoritypg.RequireAuthority(ctx, w, p.admission.scope, p.admission.epoch, p.service.scope.MaximumDuration); err != nil {
		if errors.Is(err, authoritypg.ErrAuthorityDenied) {
			return identity.ForbiddenError{}
		}
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.admission.validUntil) || !validDirectorySourcePassFrontier(p.frontier, now) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourcePassFinishPhase) lockProvider(ctx context.Context, w kernel.Work) error {
	g, scope := p.key.generation, p.key.scope
	rows, err := w.Query(ctx, directoryStartLockProviderSQL, string(scope.TenantID), string(scope.OrganizationID), scope.ProviderID,
		strconv.FormatUint(g.ProviderVersion, 10), strconv.FormatUint(g.MappingVersion, 10))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var provider string
	if err := rows.Scan(&provider); err != nil {
		return err
	}
	if rows.Next() || provider != scope.ProviderID {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

func (p *directorySourcePassFinishPhase) requireProjection(ctx context.Context, w kernel.Work, query string, version uint64) error {
	rows, err := w.Query(ctx, query, p.projectionArgs(version)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ConflictError{}
	}
	var exact bool
	if err := rows.Scan(&exact); err != nil {
		return err
	}
	if rows.Next() || !exact {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

func (p *directorySourcePassFinishPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.requireWorkScope(ctx, w, c); err != nil {
		return zero, err
	}
	// Match the native child order: SCIM authority/connection, SSO authority,
	// provider, generation. No envelope provider or policy callback runs here.
	if err := p.service.config.Source.RequireDirectorySourcePassFinishCustody(ctx, w, p, c, p.custody); err != nil {
		return zero, err
	}
	if err := p.requireCurrentAuthority(ctx, w); err != nil {
		return zero, err
	}
	if err := p.lockProvider(ctx, w); err != nil {
		return zero, err
	}
	if err := p.requireProjection(ctx, w, directorySourcePassFinishLockSQL, p.key.generation.Version); err != nil {
		return zero, err
	}
	count, err := w.Exec(ctx, directorySourcePassFinishUpdateSQL, p.projectionArgs(p.key.generation.Version)...)
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	lifecycle := p.lifecycle()
	return identity.FeatureReceipt{Operation: p.registration().Operation,
		BeforeVersion: lifecycle.BeforeVersion, AfterVersion: lifecycle.AfterVersion}, nil
}

func (p *directorySourcePassFinishPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.requireWorkScope(ctx, w, c); err != nil {
		return err
	}
	if err := p.service.config.Source.RequireDirectorySourcePassFinishCustodyAtCommit(ctx, w, p, c, p.custody); err != nil {
		return err
	}
	if err := p.requireCurrentAuthority(ctx, w); err != nil {
		return err
	}
	if err := p.lockProvider(ctx, w); err != nil {
		return err
	}
	return p.requireProjection(ctx, w, directorySourcePassFinishSuccessorSQL, p.lifecycle().AfterVersion)
}

func (p *directorySourcePassFinishPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || registration != p.registration() || binding.UserID != "" ||
		binding.AnonymousFlowID != "" || binding.ActorKind != authorization.SubjectServiceAccount ||
		lifecycle.EventType != directorySourcePassFinishEvent || lifecycle.BeforeVersion == 0 ||
		lifecycle.BeforeVersion == math.MaxUint64 || lifecycle.AfterVersion != lifecycle.BeforeVersion+1 {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// The finish, required audit, lifecycle event and terminal receipt share one
	// atomic Work. Only the kernel's locked expired pending journal proves this
	// noncommit. Current generation/source freshness cannot prove its history.
	return kernel.RecoveryNotCommitted, nil
}
