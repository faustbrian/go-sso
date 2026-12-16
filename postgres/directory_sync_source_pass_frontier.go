package postgres

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

type directorySourcePassPhase string

const (
	directorySourcePassUsersStart         directorySourcePassPhase = "users-start"
	directorySourcePassUsers              directorySourcePassPhase = "users"
	directorySourcePassGroupsStart        directorySourcePassPhase = "groups-start"
	directorySourcePassGroups             directorySourcePassPhase = "groups"
	directorySourcePassInventoryExhausted directorySourcePassPhase = "inventory-exhausted"
)

// This is structural traversal custody, never a checkpoint, child receipt or
// completion assertion. cursor must be supplied by SCIM's authenticated native
// SealDirectory{User,Group}InventoryPageCursor, not a resource ID or JSON cursor.
// The independently sealed User terminal keeps the same original recoverable
// after the final Group cursor is gone. Together the two native payloads retain
// at most 16384 bytes; neither is wrapped in another envelope. The original
// deadline remains authoritative after a process restart.
type directorySourcePassFrontier struct {
	connectionVersion uint64
	epoch             uint64
	validUntil        time.Time
	phase             directorySourcePassPhase
	cursor            []byte
	// The native terminal is retained once, independently of the changing Group
	// continuation. Finalization must fence this same original after restart.
	terminal []byte
}

func (directorySourcePassFrontier) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.directorySourcePassFrontier(redacted)"))
}

func (directorySourcePassFrontier) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func validDirectorySourcePassFrontier(f directorySourcePassFrontier, now time.Time) bool {
	if f.connectionVersion == 0 || f.epoch == 0 || f.validUntil.IsZero() || !now.Before(f.validUntil) || len(f.cursor) > 8192 || len(f.terminal) > 8192 {
		return false
	}
	switch f.phase.nativeLane() {
	case directorySourcePassUsersStart:
		return len(f.cursor) != 0 && len(f.terminal) == 0
	case directorySourcePassUsers:
		return len(f.terminal) == 0
	case directorySourcePassGroupsStart, directorySourcePassInventoryExhausted, directorySourcePassRetainedGroupsStart:
		return len(f.cursor) == 0 && len(f.terminal) != 0
	case directorySourcePassGroups, directorySourcePassRetainedGroups:
		return len(f.cursor) != 0 && len(f.terminal) != 0
	default:
		return false
	}
}

func validDirectorySourcePassAdvance(before *directorySourcePassFrontier, next directorySourcePassFrontier, now time.Time) bool {
	if !validDirectorySourcePassFrontier(next, now) {
		return false
	}
	if before == nil {
		return next.phase.nativeLane() == directorySourcePassUsersStart || next.phase == directorySourcePassUsers && len(next.cursor) == 0
	}
	if !validDirectorySourcePassFrontier(*before, now) || before.connectionVersion != next.connectionVersion ||
		before.epoch != next.epoch || !before.validUntil.Equal(next.validUntil) {
		return false
	}
	if !validDirectorySourcePassProfileAdvance(before.phase, next.phase) {
		return false
	}
	if before.phase == directorySourcePassRetainedGroupsStart || before.phase == directorySourcePassRetainedGroups {
		return bytes.Equal(before.terminal, next.terminal) && (next.phase == directorySourcePassInventoryExhausted ||
			next.phase == directorySourcePassRetainedGroups && !bytes.Equal(before.cursor, next.cursor))
	}
	previous := *before
	previous.phase = previous.phase.nativeLane()
	next.phase = next.phase.nativeLane()
	if next.phase == directorySourcePassRetainedGroupsStart {
		next.phase = directorySourcePassInventoryExhausted
	}
	switch previous.phase {
	case directorySourcePassUsersStart:
		return next.phase == directorySourcePassUsers && len(next.cursor) != 0 || next.phase == directorySourcePassGroupsStart
	case directorySourcePassUsers:
		return next.phase == directorySourcePassUsers && len(next.cursor) != 0 && !bytes.Equal(before.cursor, next.cursor) ||
			next.phase == directorySourcePassGroupsStart
	case directorySourcePassGroupsStart:
		return bytes.Equal(before.terminal, next.terminal) && (next.phase == directorySourcePassGroups || next.phase == directorySourcePassInventoryExhausted)
	case directorySourcePassGroups:
		return bytes.Equal(before.terminal, next.terminal) && (next.phase == directorySourcePassGroups && !bytes.Equal(before.cursor, next.cursor) ||
			next.phase == directorySourcePassInventoryExhausted)
	default:
		return false
	}
}

type directorySourcePassGeneration struct {
	scope      scim.Scope
	generation DirectorySyncGeneration
}

func (k directorySourcePassGeneration) arguments() []any {
	g := k.generation
	return []any{string(g.ID), string(k.scope.TenantID), string(k.scope.OrganizationID), k.scope.ProviderID, k.scope.ConnectionID,
		strconv.FormatUint(g.Number, 10), strconv.FormatUint(g.MappingVersion, 10), strconv.FormatUint(g.ProviderVersion, 10),
		g.Checkpoint[:], strconv.FormatUint(g.Version, 10)}
}

// The generation_id UNIQUE index bounds each operation to one row, irrespective
// of history. Acquire existing provider/source locks before this generation lock,
// as in native child Work. No cross-owner IO or callback runs under this lock.
const directorySourcePassKeySQL = directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$10::numeric
 AND state='running' AND pending_batch IS NULL AND pending_original IS NULL`

const directorySourcePassReadSQL = `SELECT source_pass_connection_version::text,source_pass_epoch::text,
 source_pass_valid_until,source_pass_phase,source_pass_cursor,source_pass_terminal FROM sso_providers.directory_sync_generations
 WHERE ` + directorySourcePassKeySQL + ` FOR UPDATE`

// Reading and writing are private Work participants. The caller owns native
// authorization/source-epoch fencing, original-child recovery, provider locking
// and completion eligibility; none can be inferred from this storage projection.
func readDirectorySourcePassFrontier(ctx context.Context, w kernel.Work, key directorySourcePassGeneration) (*directorySourcePassFrontier, error) {
	rows, err := w.Query(ctx, directorySourcePassReadSQL, key.arguments()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, identity.ConflictError{}
	}
	var connection, epoch, phase *string
	var deadline *time.Time
	var cursor, terminal []byte
	if err := rows.Scan(&connection, &epoch, &deadline, &phase, &cursor, &terminal); err != nil {
		return nil, err
	}
	if rows.Next() || rows.Err() != nil {
		return nil, identity.UnavailableError{}
	}
	if connection == nil && epoch == nil && phase == nil && deadline == nil && cursor == nil && terminal == nil {
		return nil, nil
	}
	if connection == nil || epoch == nil || phase == nil || deadline == nil {
		return nil, identity.UnavailableError{}
	}
	f := &directorySourcePassFrontier{phase: directorySourcePassPhase(*phase), validUntil: *deadline, cursor: bytes.Clone(cursor), terminal: bytes.Clone(terminal)}
	f.connectionVersion, err = strconv.ParseUint(*connection, 10, 64)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	f.epoch, err = strconv.ParseUint(*epoch, 10, 64)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return f, nil
}

const directorySourcePassAdvanceSQL = `UPDATE sso_providers.directory_sync_generations
 SET source_pass_connection_version=$11::numeric,source_pass_epoch=$12::numeric,
 source_pass_valid_until=$13,source_pass_phase=$14,source_pass_cursor=$15,source_pass_terminal=$18,version=version+1
 WHERE ` + directorySourcePassKeySQL + ` AND version<18446744073709551615 AND clock_timestamp()<$13
 AND source_pass_phase IS NOT DISTINCT FROM $16::text AND source_pass_cursor IS NOT DISTINCT FROM $17::bytea
 AND source_pass_terminal IS NOT DISTINCT FROM $19::bytea
 AND (source_pass_phase IS NULL OR (source_pass_connection_version=$11::numeric AND source_pass_epoch=$12::numeric
 AND source_pass_valid_until=$13))`

func advanceDirectorySourcePassFrontier(ctx context.Context, w kernel.Work, key directorySourcePassGeneration,
	before *directorySourcePassFrontier, next directorySourcePassFrontier) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !validDirectorySourcePassAdvance(before, next, now) {
		return identity.ForbiddenError{}
	}
	var phase any
	var cursor, terminal []byte
	if before != nil {
		phase, cursor, terminal = string(before.phase), before.cursor, before.terminal
	}
	var successor []byte
	if len(next.cursor) != 0 {
		successor = bytes.Clone(next.cursor)
		defer clear(successor)
	}
	args := append(key.arguments(), strconv.FormatUint(next.connectionVersion, 10), strconv.FormatUint(next.epoch, 10),
		next.validUntil, string(next.phase), successor, phase, cursor, next.terminal, terminal)
	count, err := w.Exec(ctx, directorySourcePassAdvanceSQL, args...)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}
