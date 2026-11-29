package postgres

import (
	"bytes"
	"context"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// The native request preparation retains only the exact prefix metadata and
// its commitment, never a session ID or original cache material. A failed SQL
// checkpoint cannot require a caller to reproduce a now-different cache reply.
type cacheCheckpointAttempt struct {
	Before, After ProviderDeletionSessionSettlementProgress
	Proof         [32]byte
	Failed        identity.CommandID
	Unresolved    identity.CommandID
}

const providerCacheCheckpointAttemptMaxBytes = 1024

func (p *providerDeletionSessionCheckpointPhase) validCacheUnresolved() bool {
	if p.unresolved == "" {
		return true
	}
	if p.after.Exhausted || p.after.After == "" {
		return false
	}
	prefix, err := cacheCheckpointCommandBytes(p.after.After)
	if err != nil || len(prefix) != 16 {
		return false
	}
	remaining, err := cacheCheckpointCommandBytes(p.unresolved)
	return err == nil && len(remaining) == 16 && bytes.Compare(prefix, remaining) < 0
}

func (p *providerDeletionSessionCheckpointPhase) marshalCacheCheckpointAttempt() ([]byte, error) {
	if !p.validTransition() {
		return nil, sso.ErrInvalidInput
	}
	return json.Marshal(cacheCheckpointAttempt{Before: p.before, After: p.after, Proof: p.proof, Failed: p.failed, Unresolved: p.unresolved})
}

func (p *providerDeletionSessionCheckpointPhase) openCacheCheckpointAttempt(ctx context.Context, b kernel.RequestKeyPreparationBinding,
	wire []byte,
) (cacheCheckpointAttempt, error) {
	var zero cacheCheckpointAttempt
	aad, err := p.requestContext(b)
	if err != nil || len(wire) == 0 || len(wire) > providerCacheCheckpointAttemptMaxBytes+providerEnvelopeOverheadMaximumBytes {
		return zero, sso.ErrForbidden
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return zero, sso.ErrForbidden
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	var attempt cacheCheckpointAttempt
	if err != nil || len(plain) > providerCacheCheckpointAttemptMaxBytes || json.Unmarshal(plain, &attempt) != nil {
		return zero, sso.ErrForbidden
	}
	canonical, err := json.Marshal(attempt)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, plain) {
		return zero, sso.ErrForbidden
	}
	if _, err := identity.ParseCommandID(string(attempt.Failed)); attempt.Failed != "" && (err != nil || attempt.Failed == b.Admission.CommandID) {
		return zero, sso.ErrForbidden
	}
	check := *p
	check.before, check.after, check.proof, check.unresolved = attempt.Before, attempt.After, attempt.Proof, attempt.Unresolved
	if !check.validTransition() {
		return zero, sso.ErrForbidden
	}
	return attempt, nil
}

func (p *providerDeletionSessionCheckpointPhase) resumeCacheCheckpoint(ctx context.Context, current ProviderDeletionSessionSettlementProgress,
	query ProviderDeletionSessionCacheInvalidationQuery,
) (ProviderDeletionSessionCacheInvalidationResult, error) {
	var out ProviderDeletionSessionCacheInvalidationResult
	actor, err := p.admission.session.Session.Bindings()
	if err != nil {
		return out, sso.ErrForbidden
	}
	c, _, err := p.coordinator()
	if err != nil {
		return out, providerError(ctx, err)
	}
	previousID := query.RecoverCheckpoint
	if query.FailedCheckpoint != "" {
		previousID = query.FailedCheckpoint
	}
	previous := p.commandBinding(p.requestScope(actor.UserID), previousID)
	original := providerRecovery(previous)
	op := p.operation()
	reader := p.service.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	prepared, wire, err := c.QueryRequestPreparation(ctx, original, reader, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	attempt, err := p.openCacheCheckpointAttempt(ctx, prepared, wire)
	if err != nil || p.commandBinding(prepared.Scope, prepared.Admission.CommandID) != previous {
		return out, sso.ErrForbidden
	}
	if query.ExpectedRevision != attempt.Before.Revision {
		return out, sso.ErrConflict
	}
	p.binding, p.before, p.after, p.proof, p.unresolved = previous, attempt.Before, attempt.After, attempt.Proof, attempt.Unresolved
	p.failed = attempt.Failed
	state, err := c.RecoverFeatureCommand(ctx, original, reader)
	if state.Validate() != nil || state.Binding != previous || state.Feature == nil || state.Feature.Operation != op ||
		state.Outcome == identity.CommitOutcomeCommitted && (state.Feature.BeforeVersion != p.before.Revision || state.Feature.AfterVersion != p.after.Revision) {
		if err != nil {
			return out, providerError(ctx, err)
		}
		return out, identity.UnknownCommitError{CommandID: previousID}
	}
	if query.RecoverCheckpoint != "" {
		if _, err := p.service.admitDelete(ctx); err != nil {
			return out, err
		}
		out.Checkpoint = state
		switch state.Outcome {
		case identity.CommitOutcomeNotCommitted:
			return out, identity.NotCommittedError{CommandID: previousID}
		case identity.CommitOutcomeCommitted:
			if current.Revision < attempt.After.Revision || current.Revision == attempt.After.Revision && current != attempt.After {
				// The checkpoint may have committed while this call was
				// recovering it; read the exact durable cursor again.
				current, err = p.service.readProviderDeletionSessionCacheProgress(ctx, p.rawCascade, p.generation, *p.cache)
				if err != nil || current.Revision < attempt.After.Revision || current.Revision == attempt.After.Revision && current != attempt.After {
					return out, sso.ErrUnavailable
				}
			}
			out.Progress = publicProviderDeletionSessionCacheProgress(current)
			return out, nil
		default:
			return out, identity.UnknownCommitError{CommandID: previousID}
		}
	}
	if state.Outcome != identity.CommitOutcomeNotCommitted || current != attempt.Before {
		return out, sso.ErrConflict
	}
	p.failed = previousID
	out.Checkpoint, err = p.execute(ctx)
	if err != nil {
		return out, err
	}
	out.Progress = publicProviderDeletionSessionCacheProgress(attempt.After)
	out.UnresolvedIssuance = attempt.Unresolved
	if out.UnresolvedIssuance != "" {
		return out, sso.ErrUnavailable
	}
	return out, nil
}
