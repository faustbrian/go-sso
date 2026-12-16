package postgres

import (
	"context"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

// Keep the caller's original version when later children or a restart enter
// Work against the held version. The predecessor is the authenticated original,
// never a reselected or renewed page.
type directorySourcePassChildHold struct {
	originalVersion uint64
	before          directorySourcePassFrontier
	custody         scimpostgres.DirectorySourcePassAdvanceCustody
}

const directorySelectedSourcePassHoldFrontierSQL = ` AND source_pass_connection_version=$13::numeric
 AND source_pass_epoch=$14::numeric AND source_pass_valid_until=$15
 AND clock_timestamp()<$15 AND source_pass_phase=$16
 AND source_pass_cursor IS NOT DISTINCT FROM $17::bytea AND source_pass_terminal IS NOT DISTINCT FROM $18::bytea`

const directoryHoldSelectedSourcePassPageSQL = `UPDATE sso_providers.directory_sync_generations
 SET state='reconciling',pending_batch=$10,pending_original=$11,source_pass_pending_page=$10,version=version+1,
 source_pass_prepared_marker=NULL,source_pass_prepared_original=NULL
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$12::numeric AND state='running'
 AND pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL
 AND source_pass_prepared_marker=$10 AND source_pass_prepared_original=$11` + directorySelectedSourcePassHoldFrontierSQL

const directoryContinueSelectedSourcePassPageSQL = `SELECT true FROM sso_providers.directory_sync_generations
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND version=$12::numeric+1 AND state='reconciling'
 AND pending_batch=$10 AND pending_original=$11 AND source_pass_pending_page=$10` + directorySelectedSourcePassHoldFrontierSQL + ` FOR UPDATE`

func (p *directorySyncChild) holdSelectedSourcePassPage(ctx context.Context, w kernel.Work) error {
	selected := p.sourcePassHold
	if selected == nil || selected.originalVersion == 0 || selected.originalVersion > math.MaxUint64-2 ||
		p.commitment == ([32]byte{}) || len(p.pendingOriginal) == 0 || len(p.pendingOriginal) > directoryMixedOriginalWireMaximum ||
		!validDirectorySourcePassFrontier(selected.before, p.service.scope.Clock.Now()) {
		return identity.ForbiddenError{}
	}
	before := selected.before
	args := append(p.generationArgs(), p.pendingOriginal, strconv.FormatUint(selected.originalVersion, 10),
		strconv.FormatUint(before.connectionVersion, 10), strconv.FormatUint(before.epoch, 10), before.validUntil,
		string(before.phase), before.cursor, before.terminal)
	n, err := w.Exec(ctx, directoryHoldSelectedSourcePassPageSQL, args...)
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	rows, err := w.Query(ctx, directoryContinueSelectedSourcePassPageSQL, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var held bool
	if !rows.Next() || rows.Scan(&held) != nil || !held || rows.Next() || rows.Err() != nil {
		return identity.ConflictError{}
	}
	return nil
}
