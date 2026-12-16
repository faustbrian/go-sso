package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// prepareSelectedZeroEffects is called only after the native page selector has
// mapped the complete page and proved that it requires no child effects. The
// selected successor is not settled and does not manufacture completion evidence.
func (s *DirectoryGroupSyncService) prepareSelectedZeroEffects(ctx context.Context, attempt directorySourcePassAdvanceAttempt,
	key directorySourcePassGeneration, before, next directorySourcePassFrontier) (*directorySourcePassAdvancePhase, error) {
	var kind scimpostgres.DirectorySourcePassCursorKind
	var sealed []byte
	switch {
	case before.phase.nativeLane() == directorySourcePassUsersStart:
		kind, sealed = scimpostgres.DirectorySourcePassUserStart, before.cursor
	case before.phase.nativeLane() == directorySourcePassUsers && next.phase.nativeLane() == directorySourcePassUsers:
		kind, sealed = scimpostgres.DirectorySourcePassUserCursor, next.cursor
	case before.phase.nativeLane() == directorySourcePassUsers && next.phase.nativeLane() == directorySourcePassGroupsStart:
		kind, sealed = scimpostgres.DirectorySourcePassUserTerminal, next.terminal
	case before.phase.nativeLane() == directorySourcePassGroupsStart || before.phase == directorySourcePassRetainedGroupsStart || before.phase == directorySourcePassRetainedGroups:
		kind, sealed = scimpostgres.DirectorySourcePassUserTerminal, before.terminal
	case before.phase.nativeLane() == directorySourcePassGroups:
		kind, sealed = scimpostgres.DirectorySourcePassGroupCursor, before.cursor
	default:
		return nil, sso.ErrForbidden
	}
	if attempt.ordinal != 0 || key.scope != attempt.scope || key.generation.State != DirectorySyncRunning ||
		!validDirectorySourcePassAdvance(&before, next, s.scope.Clock.Now()) {
		return nil, sso.ErrDirectoryReconciliation
	}
	custody, err := s.config.Source.PrepareDirectorySourcePassAdvanceCustody(ctx, kind, sealed)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	fields, err := custody.Fields()
	if err != nil {
		return nil, providerError(ctx, err)
	}
	source, err := directorySourcePassAdvanceSourceCommitment(fields)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	return &directorySourcePassAdvancePhase{
		service: s, key: key, before: before, next: next, custody: custody, fields: fields,
		admission: attempt.admission, binding: attempt.binding,
		noEffects: &directorySourcePassNoEffects{key: key, source: source,
			before: directorySourcePassAdvanceFrontierCommitment(before), next: directorySourcePassAdvanceFrontierCommitment(next)},
	}, nil
}

// executeSelectedAdvance begins Work only after authoritative command lookup
// and native custody preparation for the selected page. The registered phase
// checks the exact zero-effect selection or retained child outcomes again at
// Apply and commit.
func (p *directorySourcePassAdvancePhase) executeSelectedAdvance(ctx context.Context,
	occurredAt time.Time) (DirectorySourcePassAdvanceResult, error) {
	var zero DirectorySourcePassAdvanceResult
	fields, err := p.commandFields()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	registration := p.registration()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: p.binding, Operation: registration.Operation, Fields: fields,
	})
	if err != nil {
		return zero, providerError(ctx, err)
	}
	p.command = command
	coordinator, registry, err := p.service.directorySourcePassCoordinator(p)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	lifecycle := p.lifecycle()
	plan, err := directorySourcePassPlan(registry, p.binding, registration, lifecycle, occurredAt)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	cutoff := p.before.validUntil
	if p.admission.validUntil.Before(cutoff) {
		cutoff = p.admission.validUntil
	}
	workCtx, cancel := context.WithDeadline(ctx, cutoff)
	defer cancel()
	receipt, owned, err := executeProviderFeatureCommand(workCtx, coordinator, p.binding, command, plan)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if !owned {
		// A reservation race is resolved through scoped recovery, not by using
		// this attempt's local page or by interpreting conflict as absence.
		return zero, sso.ErrDirectoryReconciliation
	}
	if receipt.Binding != p.binding || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Feature == nil || receipt.Feature.Operation != registration.Operation ||
		receipt.Feature.BeforeVersion != lifecycle.BeforeVersion || receipt.Feature.AfterVersion != lifecycle.AfterVersion {
		return zero, sso.ErrDirectoryReconciliation
	}
	if _, _, err := p.service.authorizeDirectorySourcePass(ctx, p.key.scope, p.binding); err != nil {
		return zero, err
	}
	return DirectorySourcePassAdvanceResult{Completion: receipt}, nil
}
