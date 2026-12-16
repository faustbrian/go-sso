package postgres

import (
	"context"
	"errors"

	"github.com/faustbrian/go-sso"
)

// AdvanceSourcePassPage advances one original page of the explicitly selected
// native source pass. The original expected version identifies the page across
// a hold, restart or later advance. It never grants a replacement selection
// when authoritative outcome or original custody is uncertain.
func (s *DirectoryMixedSyncService) AdvanceSourcePassPage(ctx context.Context,
	request DirectorySourcePassAdvanceRequest) (DirectorySourcePassAdvanceResult, error) {
	var zero DirectorySourcePassAdvanceResult
	if s == nil || s.core == nil || ctx == nil {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.core.scope.MaximumDuration)
	defer cancel()
	initial, err := s.authorizeSourcePassAdvance(ctx, request)
	if err != nil {
		return zero, err
	}
	attempt, replay, err := s.core.lookupSourcePassAdvance(ctx, initial, request.ExpectedVersion)
	if err != nil || replay.found {
		return DirectorySourcePassAdvanceResult{Completion: replay.completion}, err
	}
	selection, err := s.core.inspectSourcePassAdvance(ctx, attempt, request.ExpectedVersion)
	if err != nil {
		return s.reconcileSourcePassAdvanceRace(ctx, initial, request.ExpectedVersion, err)
	}
	defer clear(selection.heldCiphertext)
	s, err = s.sourcePassSelectedProfile(selection.before.phase)
	if err != nil {
		return zero, err
	}
	if selection.prepared && attempt.ordinal != 0 {
		return zero, sso.ErrDirectoryReconciliation
	}
	if len(selection.heldCiphertext) != 0 {
		result, err := s.settleHeldSourcePassAdvance(ctx, attempt, selection, request.ExpectedVersion)
		if err != nil {
			return s.reconcileSourcePassAdvanceRace(ctx, initial, request.ExpectedVersion, err)
		}
		return result, nil
	}
	if attempt.ordinal != 0 {
		return zero, sso.ErrDirectoryReconciliation
	}
	next, effects, err := s.selectSourcePassAdvance(ctx, selection, request, &attempt)
	if err != nil {
		return zero, err
	}
	if len(effects) != 0 {
		return s.beginSelectedSourcePassAdvance(ctx, attempt, selection, next, effects, request.ExpectedVersion)
	}
	phase, err := s.core.prepareSelectedZeroEffects(ctx, attempt, selection.key, selection.before, next)
	if err != nil {
		return zero, err
	}
	result, err := phase.executeSelectedAdvance(ctx, s.core.scope.Clock.Now().UTC())
	if err != nil {
		return s.reconcileSourcePassAdvanceRace(ctx, initial, request.ExpectedVersion, err)
	}
	return result, nil
}

// A competing call can settle between the first journal read and the exact
// generation read or Work. Recover its original result, but never start a
// replacement selection based on this second observation.
func (s *DirectoryMixedSyncService) reconcileSourcePassAdvanceRace(ctx context.Context, initial directorySourcePassAdvanceAttempt,
	expectedVersion uint64, cause error) (DirectorySourcePassAdvanceResult, error) {
	var zero DirectorySourcePassAdvanceResult
	if !errors.Is(cause, sso.ErrDirectoryReconciliation) && !errors.Is(cause, sso.ErrConflict) {
		return zero, cause
	}
	_, replay, err := s.core.lookupSourcePassAdvance(ctx, initial, expectedVersion)
	if err != nil || replay.found {
		return DirectorySourcePassAdvanceResult{Completion: replay.completion}, err
	}
	return zero, cause
}
