package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

type directorySourcePassAdvanceReplay struct {
	completion sso.Completion
	found      bool
	// Retain the native error only with its exact validated terminal receipt.
	rollback error
}

// Lookup walks the original page's native attempts in order. It may read a
// later result after the held page has settled. Absence of a later retry is
// not permission to execute: a caller must reopen the exact held predecessor
// and repeat the source/authority fences before it admits that retry.
func (s *DirectoryGroupSyncService) lookupSourcePassAdvance(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, expectedVersion uint64) (directorySourcePassAdvanceAttempt, directorySourcePassAdvanceReplay, error) {
	for {
		replay, err := s.recoverDirectorySourcePassAdvance(ctx, attempt, expectedVersion)
		if replay.rollback == nil {
			return attempt, replay, err
		}
		if err := ctx.Err(); err != nil {
			return attempt, replay, err
		}
		if expectedVersion >= math.MaxUint64-1 {
			return attempt, replay, sso.ErrDirectoryReconciliation
		}
		// This version is used only to locate already-recorded outcomes. The
		// admitted caller checks the independently loaded held row and marker.
		next, err := directorySourcePassAdvanceNextAttemptOrdinal(attempt.scope, attempt.binding,
			expectedVersion, expectedVersion+1, attempt.ordinal, replay.completion, replay.rollback)
		if err != nil {
			return attempt, replay, err
		}
		id, err := directorySourcePassAdvanceAttemptCommandID(attempt.scope, identity.CommandID(attempt.binding.RecordID), expectedVersion, next)
		if err != nil {
			return attempt, replay, providerError(ctx, err)
		}
		attempt.binding.CommandID, attempt.binding.CorrelationID, attempt.ordinal = id, string(id), next
	}
}

// Only genuine absence permits new selection. An existing command owns its
// outcome after later pages or source expiry without observing a new source.
func (s *DirectoryGroupSyncService) recoverDirectorySourcePassAdvance(ctx context.Context,
	attempt directorySourcePassAdvanceAttempt, expectedVersion uint64) (directorySourcePassAdvanceReplay, error) {
	closed := directorySourcePassAdvanceReplay{found: true}
	commandID, err := directorySourcePassAdvanceAttemptCommandID(attempt.scope, identity.CommandID(attempt.binding.RecordID), expectedVersion, attempt.ordinal)
	if err != nil || commandID != attempt.binding.CommandID ||
		!validDirectorySourcePassAdvanceRetainedBinding(attempt.binding, attempt.binding) {
		return closed, sso.ErrForbidden
	}
	phase := &directorySourcePassAdvancePhase{
		service: s, binding: attempt.binding, admission: attempt.admission,
		key:                     directorySourcePassGeneration{scope: attempt.scope},
		recoveryExpectedVersion: expectedVersion, ordinal: attempt.ordinal,
	}
	coordinator, _, err := s.directorySourcePassCoordinator(phase)
	if err != nil {
		return closed, providerError(ctx, err)
	}
	query := providerRecovery(attempt.binding)
	observed, observationErr := coordinator.ObserveCommandAdmission(ctx, query, attempt.caller)
	if observed.Validate() != nil {
		if observationErr != nil {
			return closed, providerError(ctx, observationErr)
		}
		return closed, sso.ErrUnavailable
	}
	if observed.Absent {
		if observationErr != nil {
			return closed, providerError(ctx, observationErr)
		}
		return directorySourcePassAdvanceReplay{}, nil
	}
	retained := observed.Record.Binding
	operation := identity.SSODirectorySyncSourcePassAdvanceOperation()
	if !validDirectorySourcePassAdvanceRetainedBinding(attempt.binding, retained) ||
		observed.Record.Feature == nil || *observed.Record.Feature != operation {
		return closed, sso.ErrForbidden
	}
	// Admission may accompany an authoritative terminal failure with its native
	// classification. Recover that original receipt rather than treating the
	// error as absence or discarding its binding. Other admission errors deny.
	if observationErr != nil && observed.Record.Outcome != identity.CommitOutcomeNotCommitted {
		return closed, providerError(ctx, observationErr)
	}
	phase.binding = retained
	receipt, recoveryErr := coordinator.RecoverFeatureCommand(ctx, query, attempt.caller)
	if recoveryErr != nil && receipt.Binding.CommandID == "" {
		return closed, providerError(ctx, recoveryErr)
	}
	if err := validateDirectorySourcePassAdvanceReplayReceipt(receipt, retained, expectedVersion); err != nil {
		return closed, err
	}
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		if attempt.ordinal != 0 && (expectedVersion >= math.MaxUint64-1 || receipt.Feature.BeforeVersion != expectedVersion+1) {
			return closed, sso.ErrForbidden
		}
		// Historical policy stays in the returned original binding. Current
		// policy and actor authority independently fence committed disclosure,
		// including a receipt returned alongside a native error.
		if _, _, err := s.authorizeDirectorySourcePass(ctx, attempt.scope, attempt.binding); err != nil {
			return closed, err
		}
	}
	replay := directorySourcePassAdvanceReplay{completion: receipt, found: true}
	if receipt.Outcome == identity.CommitOutcomeNotCommitted {
		if _, unavailable := recoveryErr.(identity.UnavailableError); unavailable {
			replay.rollback = recoveryErr
		}
	}
	if recoveryErr != nil {
		return replay, providerError(ctx, recoveryErr)
	}
	if observationErr != nil {
		return replay, providerError(ctx, observationErr)
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return replay, sso.ErrDirectoryReconciliation
	}
	return replay, nil
}

func validateDirectorySourcePassAdvanceReplayReceipt(receipt sso.Completion, retained identity.CommandBinding,
	expectedVersion uint64) error {
	if receipt.Binding != retained || receipt.Validate() != nil || receipt.Feature == nil ||
		receipt.Feature.Operation != identity.SSODirectorySyncSourcePassAdvanceOperation() ||
		expectedVersion == 0 || expectedVersion == math.MaxUint64 {
		return sso.ErrForbidden
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return nil
	}
	before, after := receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion
	// No-effect selection settles directly. An effectful page has exactly one
	// prior hold; its native Advance settles that held version once. The request's
	// original expected version identifies both, never the latest generation.
	direct := before == expectedVersion && after == expectedVersion+1
	held := expectedVersion < math.MaxUint64-1 && before == expectedVersion+1 && after == expectedVersion+2
	if !direct && !held {
		return sso.ErrForbidden
	}
	return nil
}
