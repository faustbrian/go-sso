package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

// DirectorySourcePassAdvanceRequest identifies one page of an existing
// source pass. The original expected version owns retry identity. Budgets
// bound a new selection; they cannot change an already admitted selection.
type DirectorySourcePassAdvanceRequest struct {
	GenerationID    identity.CommandID
	ProviderID      sso.ProviderID
	ExpectedVersion uint64
	UserBudget      scim.SnapshotBudget
	GroupBudget     scim.SnapshotBudget
	MaximumEdges    int
}

// DirectorySourcePassAdvanceResult contains the original native command
// completion, including the settled version. Use DirectorySyncService.Status
// for current generation state; a replay does not substitute newer state.
type DirectorySourcePassAdvanceResult struct {
	Completion sso.Completion
}

type directorySourcePassAdvanceAttempt struct {
	scope     scim.Scope
	binding   identity.CommandBinding
	caller    authorization.DecisionContext
	admission directoryEdgeAdmission
	ordinal   uint8
}

func (s *DirectoryMixedSyncService) authorizeSourcePassAdvance(ctx context.Context,
	req DirectorySourcePassAdvanceRequest) (directorySourcePassAdvanceAttempt, error) {
	var zero directorySourcePassAdvanceAttempt
	budgets := DirectoryGroupInventoryDriftPageBudget{
		UserBudget: req.UserBudget, GroupBudget: req.GroupBudget, MaximumEdges: req.MaximumEdges,
	}
	if s == nil || s.core == nil || s.custody == nil || ctx == nil || req.ExpectedVersion == 0 || req.ExpectedVersion == math.MaxUint64 ||
		!validDirectoryUserInventoryPageBudget(req.UserBudget) || !validDirectoryGroupInventoryPageBudget(budgets) {
		return zero, sso.ErrInvalidInput
	}
	return s.core.authorizeOriginalSourcePassAdvance(ctx, req.GenerationID, req.ProviderID, req.ExpectedVersion)
}

func (s *DirectoryGroupSyncService) authorizeOriginalSourcePassAdvance(ctx context.Context, id identity.CommandID,
	provider sso.ProviderID, version uint64) (directorySourcePassAdvanceAttempt, error) {
	var zero directorySourcePassAdvanceAttempt
	scope := scim.Scope{TenantID: s.scope.TenantID, OrganizationID: s.scope.OrganizationID,
		ProviderID: string(provider), ConnectionID: s.scope.ConnectionID}
	commandID, err := directorySourcePassAdvanceCommandID(scope, id, version)
	if err != nil {
		return zero, err
	}
	actor, err := s.config.Source.ConfiguredDirectorySourceActor(scope)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	op := identity.SSODirectorySyncSourcePassAdvanceOperation()
	binding := identity.CommandBinding{TenantID: scope.TenantID, ActorID: actor, ActorKind: authorization.SubjectServiceAccount,
		CommandID: commandID, RecordID: string(id), CorrelationID: string(commandID), PolicyID: s.scope.PolicyID,
		PolicyVersion: s.scope.PolicyVersion, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion}
	caller, admission, err := s.authorizeDirectorySourcePass(ctx, scope, binding)
	if err != nil {
		return zero, err
	}
	return directorySourcePassAdvanceAttempt{scope: scope, binding: binding, caller: caller, admission: admission}, nil
}
