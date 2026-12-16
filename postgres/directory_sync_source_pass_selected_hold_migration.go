package postgres

// Append to the unpublished frontier expansion in the same migration. The
// nullable columns distinguish prepared custody from selected execution. Neither
// is inferred from arbitrary pending bytes or backfilled for existing holds.
// The NOT VALID check covers future writes without scanning existing rows.
// Native Work remains responsible for authorization, authenticated page/batch
// binding, exact committed child receipts, checkpoint and counter derivation.
const directorySourcePassSelectedHoldSQL = `
ALTER TABLE sso_providers.directory_sync_generations
 ADD COLUMN source_pass_pending_page bytea,
 ADD COLUMN source_pass_prepared_marker bytea,
 ADD COLUMN source_pass_prepared_original bytea,
 ADD CONSTRAINT sso_directory_source_pass_pending_page_shape CHECK (
  source_pass_pending_page IS NULL OR
  (octet_length(source_pass_pending_page)=32 AND source_pass_phase IS NOT NULL
   AND state IN ('reconciling','canceling') AND pending_batch IS NOT NULL AND pending_original IS NOT NULL
   AND source_pass_pending_page=pending_batch)) NOT VALID,
 ADD CONSTRAINT sso_directory_source_pass_prepared_shape CHECK (
  (source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL) OR
  (source_pass_prepared_marker IS NOT NULL AND source_pass_prepared_original IS NOT NULL
   AND octet_length(source_pass_prepared_marker)=32
   AND octet_length(source_pass_prepared_original) BETWEEN 1 AND 1116205
   AND source_pass_phase IS NOT NULL AND state='running'
   AND pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL)) NOT VALID;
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
  IF TG_OP='INSERT' AND NEW.source_pass_phase='users-start' AND NEW.version=1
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
  OR NOT ((OLD.source_pass_phase=NEW.source_pass_phase AND NEW.source_pass_phase IN ('users','groups')
    AND NEW.source_pass_cursor IS NOT NULL AND NEW.source_pass_cursor IS DISTINCT FROM OLD.source_pass_cursor)
   OR (OLD.source_pass_phase='users-start' AND NEW.source_pass_phase='users' AND NEW.source_pass_cursor IS NOT NULL
    AND NEW.source_pass_cursor IS DISTINCT FROM OLD.source_pass_cursor)
   OR (OLD.source_pass_phase IN ('users-start','users') AND NEW.source_pass_phase='groups-start'
    AND NEW.source_pass_cursor IS NULL AND NEW.source_pass_terminal IS NOT NULL)
   OR (OLD.source_pass_phase='groups-start' AND NEW.source_pass_phase IN ('groups','inventory-exhausted'))
   OR (OLD.source_pass_phase='groups' AND NEW.source_pass_phase='inventory-exhausted' AND NEW.source_pass_cursor IS NULL)) THEN
  RAISE EXCEPTION 'directory source pass cannot renew or rewind' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$frontier$;`
