package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// DirectorySyncSourcePassFrontierMigrationSource adds opt-in structural progress
// to the existing generation owner. Install after generation and mixed-custody
// migrations in an earlier deploy than frontier consumers. No historical row is
// rewritten, default selected, or new journal created. Reverting consumer code
// retains this forward-only expansion; there is no destructive down migration.
// Metadata locks fail after two seconds, rather than queueing ordinary traffic.
type DirectorySyncSourcePassFrontierMigrationSource struct{ Version migrations.Version }

func (s DirectorySyncSourcePassFrontierMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "sso_directory_sync_source_pass_frontier", migrations.TransactionModeDefault,
		directorySourcePassFrontierSQL+directorySourcePassSelectedHoldSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

// NOT VALID checks all future writes without scanning history under the ALTER
// lock. Historical rows necessarily have all six new nullable columns absent.
// No index is needed: the existing generation_id UNIQUE index bounds CAS/read.
const directorySourcePassFrontierSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE sso_providers.directory_sync_generations
 ADD COLUMN source_pass_connection_version numeric(20,0),
 ADD COLUMN source_pass_epoch numeric(20,0),
 ADD COLUMN source_pass_valid_until timestamptz,
 ADD COLUMN source_pass_phase text,
 ADD COLUMN source_pass_cursor bytea,
 ADD COLUMN source_pass_terminal bytea,
 ADD CONSTRAINT sso_directory_source_pass_frontier_shape CHECK (
  (source_pass_connection_version IS NULL AND source_pass_epoch IS NULL AND source_pass_valid_until IS NULL
   AND source_pass_phase IS NULL AND source_pass_cursor IS NULL AND source_pass_terminal IS NULL)
  OR (source_pass_connection_version IS NOT NULL AND source_pass_epoch IS NOT NULL
   AND source_pass_valid_until IS NOT NULL AND source_pass_phase IS NOT NULL
   AND source_pass_connection_version BETWEEN 1 AND 18446744073709551615
   AND source_pass_epoch BETWEEN 1 AND 18446744073709551615 AND isfinite(source_pass_valid_until)
   AND source_pass_phase IN ('users-start','users','groups-start','groups','inventory-exhausted')
   AND (source_pass_cursor IS NULL OR octet_length(source_pass_cursor) BETWEEN 1 AND 8192)
   AND (source_pass_terminal IS NULL OR octet_length(source_pass_terminal) BETWEEN 1 AND 8192)
   AND ((source_pass_phase='users-start' AND source_pass_cursor IS NOT NULL AND source_pass_terminal IS NULL)
    OR (source_pass_phase='users' AND source_pass_terminal IS NULL)
    OR (source_pass_phase IN ('groups-start','inventory-exhausted') AND source_pass_cursor IS NULL AND source_pass_terminal IS NOT NULL)
    OR (source_pass_phase='groups' AND source_pass_cursor IS NOT NULL AND source_pass_terminal IS NOT NULL)))) NOT VALID;
CREATE FUNCTION sso_providers.guard_directory_source_pass_frontier() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $frontier$
BEGIN
 IF TG_OP='UPDATE' AND OLD.source_pass_phase IS NOT NULL AND
  ROW(NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.connection_id,NEW.generation_id,NEW.generation,NEW.provider_version,NEW.mapping_version,NEW.mode)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.connection_id,OLD.generation_id,OLD.generation,OLD.provider_version,OLD.mapping_version,OLD.mode) THEN
  RAISE EXCEPTION 'directory source pass cannot change owner' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND ROW(NEW.source_pass_connection_version,NEW.source_pass_epoch,NEW.source_pass_valid_until,
  NEW.source_pass_phase,NEW.source_pass_cursor,NEW.source_pass_terminal) IS NOT DISTINCT FROM
  ROW(OLD.source_pass_connection_version,OLD.source_pass_epoch,OLD.source_pass_valid_until,OLD.source_pass_phase,OLD.source_pass_cursor,OLD.source_pass_terminal) THEN
  RETURN NEW;
 END IF;
 IF NEW.source_pass_phase IS NULL THEN
  IF TG_OP='INSERT' THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'directory source pass cannot be reset' USING ERRCODE='23514';
 END IF;
 IF NEW.state<>'running' OR NEW.pending_batch IS NOT NULL OR NEW.pending_original IS NOT NULL
  OR clock_timestamp()>=NEW.source_pass_valid_until THEN
  RAISE EXCEPTION 'directory source pass cannot advance unresolved or expired work' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND (OLD.state<>'running' OR OLD.pending_batch IS NOT NULL OR OLD.pending_original IS NOT NULL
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
  OR OLD.state<>'running' OR OLD.pending_batch IS NOT NULL OR OLD.pending_original IS NOT NULL
  OR (OLD.source_pass_terminal IS NOT NULL AND NEW.source_pass_terminal IS DISTINCT FROM OLD.source_pass_terminal)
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
$frontier$;
CREATE TRIGGER sso_directory_source_pass_frontier_guard
 BEFORE INSERT OR UPDATE ON sso_providers.directory_sync_generations FOR EACH ROW
 EXECUTE FUNCTION sso_providers.guard_directory_source_pass_frontier();`
