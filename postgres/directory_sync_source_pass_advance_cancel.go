package postgres

import (
	"bytes"
	"context"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// Cancellation closes only the explicitly selected held original. It does not
// write any source-pass field, including a terminal rewrapped after a child.
// generation_id's unique index bounds the exact CAS to at most one row.
const directorySourcePassAdvanceCanceledSQL = `UPDATE sso_providers.directory_sync_generations
 SET state='canceled',checkpoint=$13,pending_batch=NULL,pending_original=NULL,source_pass_pending_page=NULL,version=version+1,
 read_count=read_count+$14::numeric,applied_count=applied_count+$15::numeric,rejected_count=rejected_count+$16::numeric
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$10::numeric AND state='canceling'
 AND pending_batch=$11 AND source_pass_pending_page=$11 AND pending_original=$12 AND version<18446744073709551615
 AND read_count=$17::numeric AND applied_count=$18::numeric AND rejected_count=$19::numeric
 AND source_pass_connection_version=$20::numeric AND source_pass_epoch=$21::numeric AND source_pass_valid_until=$22
 AND clock_timestamp()<$22 AND clock_timestamp()<$26 AND source_pass_phase=$23
 AND source_pass_cursor IS NOT DISTINCT FROM $24::bytea AND source_pass_terminal IS NOT DISTINCT FROM $25::bytea`

// A nil completed result means the native owner proved a stopped incomplete
// original, not that an absent receipt proves rollback. A nonnil result must be
// the complete original's authoritative terminal outcomes. This projection
// establishes neither child settlement nor actor/provider authority.
func directorySourcePassAdvanceCanceledProjection(original directorySourcePassAdvanceHeldOriginal, completed *sso.DirectoryApplyResult,
	now time.Time) (DirectorySyncGeneration, []any, error) {
	var zero DirectorySyncGeneration
	g, scope, batch := original.key.generation, original.key.scope, original.batch
	if g.Version < 3 || g.Version == math.MaxUint64 || g.State != DirectorySyncCanceling || g.Mode != DirectorySyncApply ||
		g.ProviderVersion == 0 || g.Provider != batch.ProviderID || g.Number != batch.Generation || g.MappingVersion != batch.MappingVersion ||
		g.Checkpoint != batch.PredecessorCheckpoint || scope.TenantID != batch.TenantID || scope.OrganizationID != batch.OrganizationID ||
		scope.ProviderID != string(batch.ProviderID) || scope.ConnectionID != batch.ConnectionID ||
		original.commitment == ([32]byte{}) || len(original.ciphertext) == 0 || len(original.ciphertext) > directoryMixedOriginalWireMaximum ||
		!validDirectorySourcePassFrontier(original.before, now) || g.AppliedCount > g.ReadCount || g.RejectedCount > g.ReadCount-g.AppliedCount {
		return zero, nil, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(g.ID)); err != nil {
		return zero, nil, identity.ForbiddenError{}
	}
	if err := batch.Validate(); err != nil {
		return zero, nil, identity.ForbiddenError{}
	}
	checkpoint := g.Checkpoint
	var observed, committed, rejected uint64
	if completed != nil {
		var err error
		checkpoint, err = completed.NextCheckpoint(batch)
		if err != nil || len(completed.ChildOutcomes) != len(batch.Deltas) || len(batch.Deltas) == 0 || checkpoint == g.Checkpoint {
			return zero, nil, identity.ConflictError{}
		}
		observed = uint64(len(completed.ChildOutcomes))
		for _, receipt := range completed.ChildOutcomes {
			switch receipt.Outcome {
			case identity.CommitOutcomeCommitted:
				committed++
			case identity.CommitOutcomeNotCommitted:
				rejected++
			default:
				return zero, nil, identity.ConflictError{}
			}
		}
	}
	if g.ReadCount > math.MaxUint64-observed || g.AppliedCount > math.MaxUint64-committed || g.RejectedCount > math.MaxUint64-rejected {
		return zero, nil, identity.ConflictError{}
	}
	f := original.before
	args := append(original.key.arguments(), original.commitment[:], original.ciphertext, checkpoint[:],
		strconv.FormatUint(observed, 10), strconv.FormatUint(committed, 10), strconv.FormatUint(rejected, 10),
		strconv.FormatUint(g.ReadCount, 10), strconv.FormatUint(g.AppliedCount, 10), strconv.FormatUint(g.RejectedCount, 10),
		strconv.FormatUint(f.connectionVersion, 10), strconv.FormatUint(f.epoch, 10), f.validUntil, string(f.phase), f.cursor, f.terminal)
	g.State, g.Checkpoint, g.Version = DirectorySyncCanceled, checkpoint, g.Version+1
	g.ReadCount, g.AppliedCount, g.RejectedCount = g.ReadCount+observed, g.AppliedCount+committed, g.RejectedCount+rejected
	return g, args, nil
}

// settleSelectedSourcePassCanceled borrows the incumbent terminal cancellation
// owner's authority/provider/tombstone transaction, never positive Advance Work.
// The caller must first open the matching selected v2 original and recover its
// native child outcomes. A nil completed result requires its safe stopped path.
func (p *directorySyncChild) settleSelectedSourcePassCanceled(ctx context.Context, original directorySourcePassAdvanceHeldOriginal,
	completed *sso.DirectoryApplyResult) (DirectorySyncGeneration, error) {
	if p == nil || p.service == nil || p.sourcePassHold == nil || p.generation != original.key.generation ||
		p.admission.bindings.Scope != original.key.scope || p.commitment != original.commitment ||
		!bytes.Equal(p.pendingOriginal, original.ciphertext) || p.sourcePassHold.originalVersion == 0 ||
		p.sourcePassHold.originalVersion > math.MaxUint64-2 || p.generation.Version != p.sourcePassHold.originalVersion+2 ||
		directorySourcePassAdvanceFrontierCommitment(p.sourcePassHold.before) != directorySourcePassAdvanceFrontierCommitment(original.before) {
		return DirectorySyncGeneration{}, sso.ErrDirectoryReconciliation
	}
	actual, err := p.batch.Commitment()
	if err != nil {
		return DirectorySyncGeneration{}, sso.ErrDirectoryReconciliation
	}
	want, err := original.batch.Commitment()
	if err != nil || actual != want {
		return DirectorySyncGeneration{}, sso.ErrDirectoryReconciliation
	}
	successor, args, err := directorySourcePassAdvanceCanceledProjection(original, completed, p.service.scope.Clock.Now())
	if err != nil {
		return DirectorySyncGeneration{}, sso.ErrDirectoryReconciliation
	}
	args = append(args, p.admission.validUntil)
	if err := p.settleGeneration(ctx, directorySourcePassAdvanceCanceledSQL, args, successor.Checkpoint, DirectorySyncCanceled); err != nil {
		return DirectorySyncGeneration{}, err
	}
	return successor, nil
}
