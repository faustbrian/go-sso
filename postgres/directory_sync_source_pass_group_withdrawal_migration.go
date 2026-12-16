package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// DirectorySyncSourcePassGroupWithdrawalMigrationSource extends only the
// existing frontier's legal selected lanes. Install after the frontier expansion
// in an earlier deploy than the new optional Start profile. Historical rows and
// existing positive-only phases are unchanged. No index, backfill, second
// checkpoint store or destructive down migration is introduced. Apply the
// separate later validation phase before enabling the selected profile.
type DirectorySyncSourcePassGroupWithdrawalMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

func (s DirectorySyncSourcePassGroupWithdrawalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "sso_directory_source_pass_group_withdrawal", migrations.TransactionModeDefault,
		directorySourcePassGroupWithdrawalSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_directory_source_pass_group_withdrawal_validate", migrations.TransactionModeDefault,
		directorySourcePassGroupWithdrawalValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{m, validate}, nil
}

// Validation holds no metadata-expansion lock: the migration runner commits
// the first phase before beginning this independent forward migration.
const directorySourcePassGroupWithdrawalValidationSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE sso_providers.directory_sync_generations VALIDATE CONSTRAINT sso_directory_source_pass_frontier_shape;`

// Replace the incumbent trigger function at its single owner; prepared/held
// originals, settlement and cancellation retain the same exact restrictions.
// The NOT VALID shape expansion checks future writes without scanning history.
const directorySourcePassGroupWithdrawalSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE sso_providers.directory_sync_generations
 DROP CONSTRAINT sso_directory_source_pass_frontier_shape,
 ADD CONSTRAINT sso_directory_source_pass_frontier_shape CHECK (
  (source_pass_connection_version IS NULL AND source_pass_epoch IS NULL AND source_pass_valid_until IS NULL
   AND source_pass_phase IS NULL AND source_pass_cursor IS NULL AND source_pass_terminal IS NULL)
  OR (source_pass_connection_version IS NOT NULL AND source_pass_epoch IS NOT NULL
   AND source_pass_valid_until IS NOT NULL AND source_pass_phase IS NOT NULL
   AND source_pass_connection_version BETWEEN 1 AND 18446744073709551615
   AND source_pass_epoch BETWEEN 1 AND 18446744073709551615 AND isfinite(source_pass_valid_until)
   AND source_pass_phase IN ('users-start','users','groups-start','groups','inventory-exhausted',
    'users-start-withdrawal','users-withdrawal','groups-start-withdrawal','groups-withdrawal','retained-groups-start','retained-groups')
   AND (source_pass_cursor IS NULL OR octet_length(source_pass_cursor) BETWEEN 1 AND 8192)
   AND (source_pass_terminal IS NULL OR octet_length(source_pass_terminal) BETWEEN 1 AND 8192)
   AND ((source_pass_phase IN ('users-start','users-start-withdrawal') AND source_pass_cursor IS NOT NULL AND source_pass_terminal IS NULL)
    OR (source_pass_phase IN ('users','users-withdrawal') AND source_pass_terminal IS NULL)
    OR (source_pass_phase IN ('groups-start','groups-start-withdrawal','retained-groups-start','inventory-exhausted')
     AND source_pass_cursor IS NULL AND source_pass_terminal IS NOT NULL)
    OR (source_pass_phase IN ('groups','groups-withdrawal','retained-groups')
     AND source_pass_cursor IS NOT NULL AND source_pass_terminal IS NOT NULL)))) NOT VALID;
CREATE OR REPLACE FUNCTION sso_providers.guard_directory_source_pass_frontier() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $frontier$
DECLARE
 frontier_unchanged boolean;
 prepared_predecessor_unchanged boolean;
 selected_progress boolean := false;
BEGIN
 IF TG_OP='UPDATE' AND OLD.source_pass_phase IS NOT NULL AND
  ROW(NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.connection_id,NEW.generation_id,NEW.generation,NEW.provider_version,NEW.mapping_version,NEW.mode)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.connection_id,OLD.generation_id,OLD.generation,OLD.provider_version,OLD.mapping_version,OLD.mode) THEN
  RAISE EXCEPTION 'directory source pass cannot change owner' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.source_pass_pending_page IS NOT NULL OR NEW.source_pass_prepared_marker IS NOT NULL
   OR NEW.source_pass_prepared_original IS NOT NULL THEN
   RAISE EXCEPTION 'directory source pass selected hold requires original predecessor' USING ERRCODE='23514';
  END IF;
 ELSE
  frontier_unchanged := ROW(NEW.source_pass_connection_version,NEW.source_pass_epoch,NEW.source_pass_valid_until,
   NEW.source_pass_phase,NEW.source_pass_cursor,NEW.source_pass_terminal) IS NOT DISTINCT FROM
   ROW(OLD.source_pass_connection_version,OLD.source_pass_epoch,OLD.source_pass_valid_until,OLD.source_pass_phase,OLD.source_pass_cursor,OLD.source_pass_terminal);
  IF OLD.source_pass_prepared_marker IS NOT NULL OR NEW.source_pass_prepared_marker IS NOT NULL
   OR NEW.source_pass_prepared_original IS NOT NULL THEN
   prepared_predecessor_unchanged := frontier_unchanged AND
    ROW(NEW.checkpoint,NEW.initial_checkpoint,NEW.read_count,NEW.applied_count,NEW.rejected_count) IS NOT DISTINCT FROM
    ROW(OLD.checkpoint,OLD.initial_checkpoint,OLD.read_count,OLD.applied_count,OLD.rejected_count);
   IF OLD.source_pass_prepared_marker IS NULL THEN
    IF OLD.source_pass_phase IS NULL OR OLD.state<>'running' OR OLD.pending_batch IS NOT NULL
     OR OLD.pending_original IS NOT NULL OR OLD.source_pass_pending_page IS NOT NULL
     OR NOT prepared_predecessor_unchanged OR NEW.version<>OLD.version
     OR clock_timestamp()>=OLD.source_pass_valid_until THEN
     RAISE EXCEPTION 'directory source pass preparation requires unchanged running predecessor' USING ERRCODE='23514';
    END IF;
   ELSIF prepared_predecessor_unchanged AND NEW.state='canceled' AND NEW.version=OLD.version+1
    AND NEW.pending_batch IS NULL AND NEW.pending_original IS NULL AND NEW.source_pass_pending_page IS NULL
    AND ((NEW.source_pass_prepared_marker IS NULL AND NEW.source_pass_prepared_original IS NULL)
     OR (NEW.source_pass_prepared_marker IS NOT DISTINCT FROM OLD.source_pass_prepared_marker
      AND NEW.source_pass_prepared_original IS NOT DISTINCT FROM OLD.source_pass_prepared_original)) THEN
    -- Existing cancellation queries also run before this additive migration.
    -- Wipe here so they do not have to reference optional columns.
    NEW.source_pass_prepared_marker := NULL;
    NEW.source_pass_prepared_original := NULL;
   ELSIF NOT (prepared_predecessor_unchanged AND (
    (NEW.state='running' AND NEW.version=OLD.version
     AND NEW.source_pass_prepared_marker IS NOT DISTINCT FROM OLD.source_pass_prepared_marker
     AND NEW.source_pass_prepared_original IS NOT DISTINCT FROM OLD.source_pass_prepared_original)
    OR (NEW.state='reconciling' AND NEW.version=OLD.version+1
     AND NEW.source_pass_prepared_marker IS NULL AND NEW.source_pass_prepared_original IS NULL
     AND NEW.pending_batch IS NOT DISTINCT FROM OLD.source_pass_prepared_marker
     AND NEW.source_pass_pending_page IS NOT DISTINCT FROM OLD.source_pass_prepared_marker
     AND NEW.pending_original IS NOT DISTINCT FROM OLD.source_pass_prepared_original))) THEN
    RAISE EXCEPTION 'directory source pass prepared original cannot change or clear before first hold' USING ERRCODE='23514';
   END IF;
  END IF;
  IF OLD.source_pass_pending_page IS NULL AND NEW.source_pass_pending_page IS NOT NULL THEN
   IF OLD.source_pass_phase IS NULL OR OLD.state<>'running' OR OLD.pending_batch IS NOT NULL OR OLD.pending_original IS NOT NULL
    OR NEW.state<>'reconciling' OR NEW.pending_batch IS NULL OR NEW.pending_original IS NULL
    OR NEW.source_pass_pending_page IS DISTINCT FROM NEW.pending_batch OR octet_length(NEW.source_pass_pending_page)<>32
    OR NEW.version<>OLD.version+1 OR NEW.checkpoint IS DISTINCT FROM OLD.checkpoint OR NOT frontier_unchanged
    OR ROW(NEW.read_count,NEW.applied_count,NEW.rejected_count) IS DISTINCT FROM ROW(OLD.read_count,OLD.applied_count,OLD.rejected_count)
    OR clock_timestamp()>=OLD.source_pass_valid_until THEN
    RAISE EXCEPTION 'directory source pass selected hold requires exact original page' USING ERRCODE='23514';
   END IF;
  ELSIF OLD.source_pass_pending_page IS NOT NULL THEN
   IF NEW.source_pass_pending_page IS NOT DISTINCT FROM OLD.source_pass_pending_page THEN
    IF NEW.pending_batch IS DISTINCT FROM OLD.pending_batch OR NEW.pending_original IS DISTINCT FROM OLD.pending_original
     OR NOT frontier_unchanged OR NEW.checkpoint IS DISTINCT FROM OLD.checkpoint
     OR ROW(NEW.read_count,NEW.applied_count,NEW.rejected_count) IS DISTINCT FROM ROW(OLD.read_count,OLD.applied_count,OLD.rejected_count)
     OR NEW.version NOT IN (OLD.version,OLD.version+1)
     OR NOT ((OLD.state='reconciling' AND NEW.state IN ('reconciling','canceling')) OR (OLD.state='canceling' AND NEW.state='canceling')) THEN
     RAISE EXCEPTION 'directory source pass selected original is immutable while held' USING ERRCODE='23514';
    END IF;
   ELSE
    IF NEW.source_pass_pending_page IS NOT NULL OR NEW.pending_batch IS NOT NULL OR NEW.pending_original IS NOT NULL
     OR NEW.version<>OLD.version+1 THEN
     RAISE EXCEPTION 'directory source pass selected hold must clear atomically' USING ERRCODE='23514';
    END IF;
    IF OLD.state='reconciling' AND NEW.state='running' THEN
     IF frontier_unchanged OR NEW.checkpoint IS NOT DISTINCT FROM OLD.checkpoint
      OR NEW.read_count<=OLD.read_count OR NEW.applied_count-OLD.applied_count<>NEW.read_count-OLD.read_count
      OR NEW.rejected_count<>OLD.rejected_count THEN
      RAISE EXCEPTION 'directory source pass selected settlement requires all committed effects' USING ERRCODE='23514';
     END IF;
     selected_progress := true;
    ELSIF OLD.state='canceling' AND NEW.state='canceled' THEN
     IF NOT frontier_unchanged OR NOT (
      (NEW.checkpoint IS NOT DISTINCT FROM OLD.checkpoint AND
       ROW(NEW.read_count,NEW.applied_count,NEW.rejected_count) IS NOT DISTINCT FROM ROW(OLD.read_count,OLD.applied_count,OLD.rejected_count))
      OR (NEW.checkpoint IS DISTINCT FROM OLD.checkpoint AND NEW.read_count>OLD.read_count
       AND NEW.applied_count>=OLD.applied_count AND NEW.rejected_count>=OLD.rejected_count
       AND NEW.read_count-OLD.read_count=(NEW.applied_count-OLD.applied_count)+(NEW.rejected_count-OLD.rejected_count))) THEN
      RAISE EXCEPTION 'directory source pass cancellation cannot advance a page' USING ERRCODE='23514';
     END IF;
    ELSE
     RAISE EXCEPTION 'directory source pass selected hold cannot reopen or skip cancellation' USING ERRCODE='23514';
    END IF;
   END IF;
  END IF;
  -- Ordinary generations remain outside this fence. Selected generations
  -- take custody through the prepared-page transition above and settle
  -- through its held successor. A legacy writer keeps the frontier unchanged.
  IF OLD.source_pass_phase IS NOT NULL AND OLD.source_pass_pending_page IS NULL AND NEW.source_pass_pending_page IS NULL
   AND (NEW.pending_batch IS NOT NULL OR NEW.pending_original IS NOT NULL OR
    (frontier_unchanged AND ROW(NEW.checkpoint,NEW.read_count,NEW.applied_count,NEW.rejected_count) IS DISTINCT FROM
     ROW(OLD.checkpoint,OLD.read_count,OLD.applied_count,OLD.rejected_count))) THEN
   RAISE EXCEPTION 'directory source pass requires selected page custody' USING ERRCODE='23514';
  END IF;
  IF frontier_unchanged THEN RETURN NEW; END IF;
 END IF;
 IF NEW.source_pass_phase IS NULL THEN
  IF TG_OP='INSERT' THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'directory source pass cannot be reset' USING ERRCODE='23514';
 END IF;
 IF NEW.state<>'running' OR NEW.pending_batch IS NOT NULL OR NEW.pending_original IS NOT NULL OR NEW.source_pass_pending_page IS NOT NULL
  OR clock_timestamp()>=NEW.source_pass_valid_until THEN
  RAISE EXCEPTION 'directory source pass cannot advance unresolved or expired work' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND NOT selected_progress AND (OLD.state<>'running' OR OLD.pending_batch IS NOT NULL OR OLD.pending_original IS NOT NULL
  OR NEW.version<>OLD.version+1 OR NEW.checkpoint IS DISTINCT FROM OLD.checkpoint) THEN
  RAISE EXCEPTION 'directory source pass requires settled predecessor CAS' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' OR OLD.source_pass_phase IS NULL THEN
  IF TG_OP='INSERT' AND NEW.source_pass_phase IN ('users-start','users-start-withdrawal') AND NEW.version=1
   AND NEW.source_pass_cursor IS NOT NULL AND NEW.source_pass_terminal IS NULL THEN RETURN NEW; END IF;
  IF NEW.source_pass_phase<>'users' OR NEW.source_pass_cursor IS NOT NULL OR NEW.source_pass_terminal IS NOT NULL THEN
   RAISE EXCEPTION 'directory source pass must start with Users' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF ROW(NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.connection_id,NEW.generation_id,
  NEW.source_pass_connection_version,NEW.source_pass_epoch,NEW.source_pass_valid_until)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.connection_id,OLD.generation_id,
  OLD.source_pass_connection_version,OLD.source_pass_epoch,OLD.source_pass_valid_until)
  OR (NOT selected_progress AND (OLD.state<>'running' OR OLD.pending_batch IS NOT NULL OR OLD.pending_original IS NOT NULL
   OR (OLD.source_pass_terminal IS NOT NULL AND NEW.source_pass_terminal IS DISTINCT FROM OLD.source_pass_terminal)))
  OR NOT ((OLD.source_pass_phase=NEW.source_pass_phase AND NEW.source_pass_phase IN ('users','groups','users-withdrawal','groups-withdrawal','retained-groups')
    AND NEW.source_pass_cursor IS NOT NULL AND NEW.source_pass_cursor IS DISTINCT FROM OLD.source_pass_cursor)
   OR (OLD.source_pass_phase='users-start' AND NEW.source_pass_phase='users' AND NEW.source_pass_cursor IS NOT NULL
    AND NEW.source_pass_cursor IS DISTINCT FROM OLD.source_pass_cursor)
   OR (OLD.source_pass_phase IN ('users-start','users') AND NEW.source_pass_phase='groups-start'
    AND NEW.source_pass_cursor IS NULL AND NEW.source_pass_terminal IS NOT NULL)
   OR (OLD.source_pass_phase='groups-start' AND NEW.source_pass_phase IN ('groups','inventory-exhausted'))
   OR (OLD.source_pass_phase='groups' AND NEW.source_pass_phase='inventory-exhausted' AND NEW.source_pass_cursor IS NULL)
   OR (OLD.source_pass_phase='users-start-withdrawal' AND NEW.source_pass_phase='users-withdrawal'
    AND NEW.source_pass_cursor IS NOT NULL AND NEW.source_pass_cursor IS DISTINCT FROM OLD.source_pass_cursor)
   OR (OLD.source_pass_phase IN ('users-start-withdrawal','users-withdrawal') AND NEW.source_pass_phase='groups-start-withdrawal'
    AND NEW.source_pass_cursor IS NULL AND NEW.source_pass_terminal IS NOT NULL)
   OR (OLD.source_pass_phase='groups-start-withdrawal' AND NEW.source_pass_phase IN ('groups-withdrawal','retained-groups-start'))
   OR (OLD.source_pass_phase='groups-withdrawal' AND NEW.source_pass_phase='retained-groups-start' AND NEW.source_pass_cursor IS NULL)
   OR (OLD.source_pass_phase IN ('retained-groups-start','retained-groups') AND NEW.source_pass_phase='retained-groups'
    AND NEW.source_pass_cursor IS NOT NULL AND NEW.source_pass_cursor IS DISTINCT FROM OLD.source_pass_cursor)
   OR (OLD.source_pass_phase IN ('retained-groups-start','retained-groups') AND NEW.source_pass_phase='inventory-exhausted'
    AND NEW.source_pass_cursor IS NULL)) THEN
  RAISE EXCEPTION 'directory source pass cannot renew or rewind' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$frontier$;`
