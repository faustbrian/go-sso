package postgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const directoryInspectSourcePassColumns = `source_pass_connection_version::text,source_pass_epoch::text,
 source_pass_valid_until,source_pass_phase,source_pass_cursor,source_pass_terminal`

const directoryInspectNewSourcePassPageSQL = `SELECT ` + directoryInspectSourcePassColumns + `
 ,source_pass_prepared_marker,source_pass_prepared_original
 FROM sso_providers.directory_sync_generations WHERE ` + directorySourcePassKeySQL + `
 AND source_pass_phase IS NOT NULL AND source_pass_pending_page IS NULL`

const directoryInspectHeldSourcePassPageSQL = `SELECT ` + directoryInspectSourcePassColumns + `,
 pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE ` + directoryGroupGenerationKey + `
 AND checkpoint=$9 AND version=$10::numeric AND state='reconciling' AND source_pass_phase IS NOT NULL
 AND source_pass_pending_page=pending_batch AND pending_original IS NOT NULL`

const directoryInspectCanceledSourcePassPageSQL = `SELECT ` + directoryInspectSourcePassColumns + `,
 pending_batch,pending_original FROM sso_providers.directory_sync_generations WHERE ` + directoryGroupGenerationKey + `
 AND checkpoint=$9 AND version=$10::numeric AND state='canceling' AND source_pass_phase IS NOT NULL
 AND source_pass_pending_page=pending_batch AND pending_original IS NOT NULL`

type directorySourcePassPageSelection struct {
	key            directorySourcePassGeneration
	before         directorySourcePassFrontier
	heldCommitment [32]byte
	heldCiphertext []byte
	prepared       bool
}

// Inspect only after current service-account authorization and durable
// command lookup. These reads select private storage custody; the original
// source and transition must be authenticated and checked again inside Work.
func (s *DirectoryGroupSyncService) inspectSourcePassAdvance(ctx context.Context, attempt directorySourcePassAdvanceAttempt,
	expectedVersion uint64) (directorySourcePassPageSelection, error) {
	var zero directorySourcePassPageSelection
	scope := attempt.scope
	id := identity.CommandID(attempt.binding.RecordID)
	stored, err := readDirectoryGeneration(ctx, s.pool, id, scope.TenantID, string(scope.OrganizationID), scope.ConnectionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	g := stored.current
	if string(g.Provider) != scope.ProviderID || g.Mode != DirectorySyncApply {
		return zero, sso.ErrForbidden
	}
	selection := directorySourcePassPageSelection{key: directorySourcePassGeneration{scope: scope, generation: g}}
	var sql string
	switch {
	case g.State == DirectorySyncRunning && g.Version == expectedVersion:
		sql = directoryInspectNewSourcePassPageSQL
	case g.State == DirectorySyncReconciling && g.Version > expectedVersion && g.Version-expectedVersion == 1:
		sql = directoryInspectHeldSourcePassPageSQL
	default:
		return zero, sso.ErrDirectoryReconciliation
	}
	selection, err = s.readSourcePassPage(ctx, selection.key, sql)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrDirectoryReconciliation
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	return selection, nil
}

func (s *DirectoryGroupSyncService) readSourcePassPage(ctx context.Context, key directorySourcePassGeneration,
	sql string) (directorySourcePassPageSelection, error) {
	var zero directorySourcePassPageSelection
	selection := directorySourcePassPageSelection{key: key}
	before := &selection.before
	var connectionVersion, epoch, phase string
	var heldMarker []byte
	err := s.pool.Raw().QueryRow(ctx, sql, key.arguments()...).Scan(&connectionVersion, &epoch, &before.validUntil,
		&phase, &before.cursor, &before.terminal, &heldMarker, &selection.heldCiphertext)
	if err != nil {
		clear(selection.heldCiphertext)
		return zero, err
	}
	before.phase = directorySourcePassPhase(phase)
	before.connectionVersion, err = strconv.ParseUint(connectionVersion, 10, 64)
	if err != nil {
		clear(selection.heldCiphertext)
		return zero, sso.ErrUnavailable
	}
	before.epoch, err = strconv.ParseUint(epoch, 10, 64)
	if err != nil || !validDirectorySourcePassFrontier(*before, s.scope.Clock.Now()) {
		clear(selection.heldCiphertext)
		return zero, sso.ErrForbidden
	}
	if key.generation.State != DirectorySyncRunning || heldMarker != nil || selection.heldCiphertext != nil {
		copy(selection.heldCommitment[:], heldMarker)
		if len(heldMarker) != len(selection.heldCommitment) || selection.heldCommitment == ([32]byte{}) ||
			len(selection.heldCiphertext) == 0 || len(selection.heldCiphertext) > directoryMixedOriginalWireMaximum {
			clear(selection.heldCiphertext)
			return zero, sso.ErrForbidden
		}
		selection.prepared = key.generation.State == DirectorySyncRunning
	}
	return selection, nil
}
