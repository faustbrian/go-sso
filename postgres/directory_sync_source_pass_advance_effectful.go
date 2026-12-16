package postgres

import (
	"bytes"
	"context"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

// The selected original owner supplies these only after opening the exact
// pending_original and recovering every original child from its native owner.
// commitment is the actual pending marker, including its original page/profile
// binding, never a marker recomputed from an authorized rewrap. Neither this
// carrier nor this helper grants source, actor, provider or settlement authority.
type directorySourcePassAdvanceHeldOriginal struct {
	key        directorySourcePassGeneration
	batch      sso.DirectoryDeltaBatch
	commitment [32]byte
	ciphertext []byte
	before     directorySourcePassFrontier
	next       directorySourcePassFrontier
}

// One conditional write owns checkpoint, pending input, counters and frontier.
// Its exact generation_id is unique, so history cannot widen the candidate set.
// The hold already advanced the version once; this update advances that actual
// held version only once, not once for settlement and again for the frontier.
const directorySourcePassAdvanceEffectsSQL = `UPDATE sso_providers.directory_sync_generations
 SET state='running',checkpoint=$13,pending_batch=NULL,pending_original=NULL,source_pass_pending_page=NULL,version=version+1,
 read_count=read_count+$14::numeric,applied_count=applied_count+$14::numeric,
 source_pass_phase=$24,source_pass_cursor=$25,source_pass_terminal=$26
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$10::numeric AND state='reconciling'
 AND pending_batch=$11 AND source_pass_pending_page=$11 AND pending_original=$12 AND version<18446744073709551615
 AND read_count=$15::numeric AND applied_count=$16::numeric AND rejected_count=$17::numeric
 AND source_pass_connection_version=$18::numeric AND source_pass_epoch=$19::numeric AND source_pass_valid_until=$20
 AND clock_timestamp()<$20 AND source_pass_phase=$21
 AND source_pass_cursor IS NOT DISTINCT FROM $22::bytea AND source_pass_terminal IS NOT DISTINCT FROM $23::bytea`

const directorySourcePassAdvanceEffectsSuccessorSQL = `SELECT true FROM sso_providers.directory_sync_generations
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$10::numeric AND state='running'
 AND pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL
 AND read_count=$11::numeric AND applied_count=$12::numeric AND rejected_count=$13::numeric
 AND source_pass_connection_version=$14::numeric AND source_pass_epoch=$15::numeric AND source_pass_valid_until=$16
 AND clock_timestamp()<$16 AND source_pass_phase=$17
 AND source_pass_cursor IS NOT DISTINCT FROM $18::bytea AND source_pass_terminal IS NOT DISTINCT FROM $19::bytea FOR UPDATE`

// Unlike an ordinary unchanged-owner page, an effectful page may retain a
// terminal rewrapped through native committed Organization successors. The
// selected contributor authenticates that exact successor before Work and
// fences it at Apply and commit. Structural progression therefore compares the
// original epoch/deadline and legal lane, not old and rewrapped terminal bytes.
func validDirectorySourcePassEffectfulAdvance(before, next directorySourcePassFrontier, now time.Time) bool {
	if !validDirectorySourcePassFrontier(before, now) || !validDirectorySourcePassFrontier(next, now) ||
		before.connectionVersion != next.connectionVersion || before.epoch != next.epoch || !before.validUntil.Equal(next.validUntil) {
		return false
	}
	if !validDirectorySourcePassProfileAdvance(before.phase, next.phase) {
		return false
	}
	if before.phase == directorySourcePassRetainedGroupsStart || before.phase == directorySourcePassRetainedGroups {
		return next.phase == directorySourcePassInventoryExhausted || next.phase == directorySourcePassRetainedGroups && !bytes.Equal(before.cursor, next.cursor)
	}
	before.phase, next.phase = before.phase.nativeLane(), next.phase.nativeLane()
	if next.phase == directorySourcePassRetainedGroupsStart {
		next.phase = directorySourcePassInventoryExhausted
	}
	switch before.phase {
	case directorySourcePassUsersStart:
		return next.phase == directorySourcePassUsers && len(next.cursor) != 0 || next.phase == directorySourcePassGroupsStart
	case directorySourcePassUsers:
		return next.phase == directorySourcePassUsers && len(next.cursor) != 0 && !bytes.Equal(before.cursor, next.cursor) ||
			next.phase == directorySourcePassGroupsStart
	case directorySourcePassGroupsStart:
		return next.phase == directorySourcePassGroups || next.phase == directorySourcePassInventoryExhausted
	case directorySourcePassGroups:
		return next.phase == directorySourcePassGroups && !bytes.Equal(before.cursor, next.cursor) || next.phase == directorySourcePassInventoryExhausted
	default:
		return false
	}
}

func directorySourcePassAdvanceEffectsProjection(original directorySourcePassAdvanceHeldOriginal, result sso.DirectoryApplyResult,
	now time.Time) (DirectorySyncGeneration, []any, error) {
	var zero DirectorySyncGeneration
	g, scope, batch := original.key.generation, original.key.scope, original.batch
	if g.Version < 2 || g.Version == math.MaxUint64 || g.State != DirectorySyncReconciling || g.Mode != DirectorySyncApply ||
		g.ProviderVersion == 0 || g.Provider != batch.ProviderID || g.Number != batch.Generation || g.MappingVersion != batch.MappingVersion ||
		g.Checkpoint != batch.PredecessorCheckpoint || scope.TenantID != batch.TenantID || scope.OrganizationID != batch.OrganizationID ||
		scope.ProviderID != string(batch.ProviderID) || scope.ConnectionID != batch.ConnectionID ||
		original.commitment == ([32]byte{}) || len(original.ciphertext) == 0 || len(original.ciphertext) > directoryMixedOriginalWireMaximum ||
		!validDirectorySourcePassEffectfulAdvance(original.before, original.next, now) {
		return zero, nil, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(g.ID)); err != nil {
		return zero, nil, identity.ForbiddenError{}
	}
	checkpoint, err := result.NextCheckpoint(batch)
	if err != nil || len(result.ChildOutcomes) != len(batch.Deltas) || len(batch.Deltas) == 0 {
		return zero, nil, identity.ConflictError{}
	}
	for _, receipt := range result.ChildOutcomes {
		if receipt.Outcome != identity.CommitOutcomeCommitted {
			return zero, nil, identity.ConflictError{}
		}
	}
	count := uint64(len(batch.Deltas))
	if g.ReadCount > math.MaxUint64-count || g.AppliedCount > math.MaxUint64-count ||
		g.AppliedCount > g.ReadCount || g.RejectedCount > g.ReadCount-g.AppliedCount {
		return zero, nil, identity.ConflictError{}
	}
	var cursor, terminal []byte
	if len(original.next.cursor) != 0 {
		cursor = original.next.cursor
	}
	if len(original.next.terminal) != 0 {
		terminal = original.next.terminal
	}
	args := append(original.key.arguments(), original.commitment[:], original.ciphertext, checkpoint[:], strconv.FormatUint(count, 10),
		strconv.FormatUint(g.ReadCount, 10), strconv.FormatUint(g.AppliedCount, 10), strconv.FormatUint(g.RejectedCount, 10),
		strconv.FormatUint(original.before.connectionVersion, 10), strconv.FormatUint(original.before.epoch, 10), original.before.validUntil,
		string(original.before.phase), original.before.cursor, original.before.terminal, string(original.next.phase), cursor, terminal)
	g.State, g.Checkpoint, g.Version = DirectorySyncRunning, checkpoint, g.Version+1
	g.ReadCount, g.AppliedCount = g.ReadCount+count, g.AppliedCount+count
	return g, args, nil
}

func requireDirectorySourcePassAdvanceEffectsWork(ctx context.Context, w kernel.Work, owner *directorySourcePassAdvancePhase,
	command identity.Command, original directorySourcePassAdvanceHeldOriginal) error {
	if owner == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	g := original.key.generation
	if err != nil || registration != kernel.SSODirectorySyncSourcePassAdvanceRegistration() ||
		!validDirectorySourcePassAdvanceRetainedBinding(binding, binding) || binding.TenantID != original.key.scope.TenantID ||
		binding.RecordID != string(g.ID) || g.Version < 2 || g.Version == math.MaxUint64 ||
		lifecycle.EventType != directorySourcePassAdvanceEvent || lifecycle.BeforeVersion != g.Version || lifecycle.AfterVersion != g.Version+1 {
		return identity.ForbiddenError{}
	}
	id, err := directorySourcePassAdvanceAttemptCommandID(original.key.scope, g.ID, g.Version-1, owner.ordinal)
	if err != nil || binding.CommandID != id {
		return identity.ForbiddenError{}
	}
	return nil
}

// settleDirectorySourcePassAdvanceEffects borrows only the selected dedicated
// Advance contributor's exact Apply Work. That contributor must already have
// validated the original binding, original/authorized-successor SCIM custody,
// current SSO authority and provider lock, and must repeat its fences at commit.
// Propagate every error. The returned status is provisional until the native
// command commits; this function creates no receipt, coordinator or transaction.
func settleDirectorySourcePassAdvanceEffects(ctx context.Context, w kernel.Work, owner *directorySourcePassAdvancePhase,
	command identity.Command, original directorySourcePassAdvanceHeldOriginal, result sso.DirectoryApplyResult) (DirectorySyncGeneration, error) {
	if err := requireDirectorySourcePassAdvanceEffectsWork(ctx, w, owner, command, original); err != nil {
		return DirectorySyncGeneration{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return DirectorySyncGeneration{}, err
	}
	successor, args, err := directorySourcePassAdvanceEffectsProjection(original, result, now)
	if err != nil {
		return DirectorySyncGeneration{}, err
	}
	count, err := w.Exec(ctx, directorySourcePassAdvanceEffectsSQL, args...)
	if err != nil {
		return DirectorySyncGeneration{}, err
	}
	if count != 1 {
		return DirectorySyncGeneration{}, identity.ConflictError{}
	}
	return successor, nil
}

// requireDirectorySourcePassAdvanceEffectsSuccessor verifies the same atomic
// projection during the selected owner's commit checks, after its independent
// custody/actor/provider fences. It is not a replay or recovery shortcut.
func requireDirectorySourcePassAdvanceEffectsSuccessor(ctx context.Context, w kernel.Work, owner *directorySourcePassAdvancePhase,
	command identity.Command, original directorySourcePassAdvanceHeldOriginal, result sso.DirectoryApplyResult) error {
	if err := requireDirectorySourcePassAdvanceEffectsWork(ctx, w, owner, command, original); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	successor, _, err := directorySourcePassAdvanceEffectsProjection(original, result, now)
	if err != nil {
		return err
	}
	key := original.key
	key.generation = successor
	f := original.next
	var cursor, terminal []byte
	if len(f.cursor) != 0 {
		cursor = f.cursor
	}
	if len(f.terminal) != 0 {
		terminal = f.terminal
	}
	args := append(key.arguments(), strconv.FormatUint(successor.ReadCount, 10), strconv.FormatUint(successor.AppliedCount, 10),
		strconv.FormatUint(successor.RejectedCount, 10), strconv.FormatUint(f.connectionVersion, 10), strconv.FormatUint(f.epoch, 10),
		f.validUntil, string(f.phase), cursor, terminal)
	rows, err := w.Query(ctx, directorySourcePassAdvanceEffectsSuccessorSQL, args...)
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
