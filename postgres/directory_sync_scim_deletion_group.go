package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// DirectorySyncSCIMDeletionGroupRequest selects one original held direct Group
// child and the pending deletion of that exact managed SCIM connection. Retain
// the original batch, expected generation version and key across retries. Do
// not mutate Batch.Deltas concurrently with the call.
type DirectorySyncSCIMDeletionGroupRequest struct {
	Deletion        scimpostgres.ConnectionDeletionBulkScope
	GenerationID    identity.CommandID
	ExpectedVersion uint64
	Batch           sso.DirectoryDeltaBatch
	Key             identity.IdempotencyKey
}

func (DirectorySyncSCIMDeletionGroupRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.DirectorySyncSCIMDeletionGroupRequest(redacted)"))
}
func (DirectorySyncSCIMDeletionGroupRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectorySyncSCIMDeletionGroupRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// DirectorySyncSCIMDeletionGroupResult reports the canceled generation and
// administrator's original committed reconciliation. It contains no original
// provisioning receipt or cascade acknowledgement.
type DirectorySyncSCIMDeletionGroupResult struct {
	Generation DirectorySyncGeneration
	Completion identity.CommandResult
}

// ReconcileSCIMDeletionGroup settles an already committed singleton Group child
// after standalone managed SCIM deletion. Select the same connection through
// WithManagedSCIMSource and supply the original batch and mapping. The current
// human administrator must have fresh SSO write authority. No live SCIM bearer
// is needed. Pending/unknown originals and multiple children are not eligible.
// A keyed retry recovers the original settlement and does not reapply the child.
func (s *DirectorySyncService) ReconcileSCIMDeletionGroup(ctx context.Context, mapping scimorganization.DirectoryMapper,
	r DirectorySyncSCIMDeletionGroupRequest,
) (DirectorySyncSCIMDeletionGroupResult, error) {
	var zero DirectorySyncSCIMDeletionGroupResult
	if s == nil || s.provider == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion == math.MaxUint64 || len(r.Batch.Deltas) != 1 {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.GenerationID)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	source, selected := s.scimSource.(*scimpostgres.ManagedDirectoryStartSource)
	if !selected || source == nil {
		return zero, sso.ErrInvalidInput
	}
	p := s.provider
	ctx, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	admin, err := p.admitFreshProviderWrite(ctx, s.authority.ObserveDirectorySyncAuthorization)
	if err != nil {
		return zero, err
	}
	phase, fields, err := s.prepareSCIMDeletionGroup(r, source, mapping, admin)
	if err != nil {
		return zero, err
	}
	stored, err := s.readGeneration(ctx, r.GenerationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if !phase.matchesGeneration(stored.current) {
		return zero, sso.ErrForbidden
	}
	phase.before = stored.current
	completion, err := phase.run(ctx, fields)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	transition := phase.lifecycle()
	if completion.Outcome != identity.CommitOutcomeCommitted || completion.Binding != phase.binding || completion.Validate() != nil ||
		completion.Feature == nil || *completion.Feature != (identity.FeatureReceipt{Operation: directorySyncSCIMDeletionGroupOperation(),
		BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}) {
		return zero, sso.ErrUnavailable
	}
	stored, err = s.readGeneration(ctx, r.GenerationID)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	current := stored.current
	if !phase.matchesGeneration(current) || current.State != DirectorySyncCanceled || current.Version != transition.AfterVersion {
		return zero, sso.ErrUnavailable
	}
	if _, err := p.admitFreshProviderWrite(ctx, s.authority.ObserveDirectorySyncAuthorization); err != nil {
		return zero, err
	}
	return DirectorySyncSCIMDeletionGroupResult{Generation: current, Completion: completion}, nil
}

func (s *DirectorySyncService) prepareSCIMDeletionGroup(r DirectorySyncSCIMDeletionGroupRequest, source *scimpostgres.ManagedDirectoryStartSource,
	mapping scimorganization.DirectoryMapper, admin providerAdmission,
) (*directorySCIMDeletionGroupPhase, []identity.FeatureField, error) {
	b := r.Batch
	c := r.Deletion.Connection
	if b.TenantID != s.provider.authentication.TenantID || string(b.OrganizationID) != s.provider.updateOrganization || b.ConnectionID != s.connection ||
		b.TenantID != c.TenantID || b.OrganizationID != c.OrganizationID || string(b.ProviderID) != string(c.ProviderID) || b.ConnectionID != string(c.ProviderConnectionID) {
		return nil, nil, sso.ErrForbidden
	}
	fields, err := source.PendingDeletionFields(r.Deletion)
	if err != nil {
		return nil, nil, providerError(nil, err)
	}
	mapped, err := mapping.MapDirectoryDelta(b)
	if err != nil || len(mapped.Memberships) != 1 {
		return nil, nil, sso.ErrInvalidInput
	}
	r.Batch = mapped.Source
	membership := mapped.Memberships[0]
	grant, err := (organizationpg.DirectoryTeamGrantScope{TenantID: b.TenantID, OrganizationID: b.OrganizationID,
		ProviderID: organization.ID(c.ProviderID), ConnectionID: organization.ID(c.ProviderConnectionID), GroupID: organization.ID(membership.GroupID),
		TeamID: membership.TeamID, UserID: membership.UserID}).RecordID()
	if err != nil {
		return nil, nil, sso.ErrInvalidInput
	}
	commitment, err := r.Batch.Commitment()
	if err != nil {
		return nil, nil, sso.ErrInvalidInput
	}
	child := kernel.SSODirectoryDeletionCommittedGroupChildScope{CommandID: membership.CommandID,
		UserID: membership.UserID, GrantRecordID: grant, BatchCommitment: commitment}
	childFields, err := child.Fields()
	if err != nil {
		return nil, nil, sso.ErrInvalidInput
	}
	fields = append(fields, childFields...)
	fields = append(fields,
		identity.FeatureField{Name: "directory.generation-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.GenerationID)}},
		identity.FeatureField{Name: "directory.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedVersion}})
	return &directorySCIMDeletionGroupPhase{service: s, source: source, admin: admin, request: r, child: child}, fields, nil
}

func (p *directorySCIMDeletionGroupPhase) matchesGeneration(g DirectorySyncGeneration) bool {
	b := p.request.Batch
	return g.ID == p.request.GenerationID && g.Provider == b.ProviderID && g.Number == b.Generation &&
		g.MappingVersion == b.MappingVersion && g.Mode == DirectorySyncApply
}

func (p *directorySCIMDeletionGroupPhase) run(ctx context.Context, fields []identity.FeatureField) (identity.CommandResult, error) {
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
	op := directorySyncSCIMDeletionGroupOperation()
	scope := kernel.RequestKeyScope{TenantID: s.authentication.TenantID, ActorID: identity.ActorID(session.UserID),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	admitted, err := coordinator.ResolveRequestKey(ctx, scope, p.request.Key, intent, s.kernelDecisionFor(session.UserID, "identity.request-admission", op.OperationID, op.OperationID))
	if err != nil {
		return zero, err
	}
	p.binding = identity.CommandBinding{CommandID: admitted.CommandID, TenantID: scope.TenantID, UserID: session.UserID,
		ActorID: scope.ActorID, ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(p.request.GenerationID), CorrelationID: string(admitted.CommandID), PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion}
	query, caller := providerRecovery(p.binding), s.kernelDecisionFor(session.UserID, "identity.user", string(session.UserID), op.OperationID)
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
	if p.before.Version != p.request.ExpectedVersion || p.before.Checkpoint != p.request.Batch.PredecessorCheckpoint ||
		(p.before.State != DirectorySyncReconciling && p.before.State != DirectorySyncCanceling) {
		return zero, sso.ErrConflict
	}
	result, owned, err := p.execute(ctx, coordinator, registry, fields)
	if !owned && result.Binding.CommandID != "" {
		return coordinator.RecoverFeatureCommand(ctx, query, caller)
	}
	return result, err
}

func (p *directorySCIMDeletionGroupPhase) updateArgs(successor [32]byte) []any {
	b := p.request.Batch
	return []any{p.binding.RecordID, string(b.TenantID), string(b.OrganizationID), string(b.ProviderID), b.ConnectionID,
		strconv.FormatUint(b.Generation, 10), strconv.FormatUint(b.MappingVersion, 10), strconv.FormatUint(p.before.ProviderVersion, 10),
		b.PredecessorCheckpoint[:], p.child.BatchCommitment[:], successor[:], strconv.FormatUint(p.request.ExpectedVersion, 10)}
}
