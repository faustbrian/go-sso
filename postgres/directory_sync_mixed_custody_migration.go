package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// DirectorySyncMixedCustodyMigrationSource expands generation storage for one
// sealed pending original. Install after DirectorySyncGenerationMigrationSource
// and before enabling WithRetainedMixedChildren. Existing explicit-input writers
// remain compatible. Installation takes only a bounded metadata lock, does no
// backfill, and is forward-only. Code rollback must retain this expansion and its
// atomic wipe guard; no settled generation retains confidential batch input.
type DirectorySyncMixedCustodyMigrationSource struct{ Version migrations.Version }

func (s DirectorySyncMixedCustodyMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "sso_directory_sync_mixed_custody", migrations.TransactionModeDefault, directorySyncMixedCustodySQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const directorySyncMixedCustodySQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE sso_providers.directory_sync_generations ADD COLUMN pending_original bytea;
CREATE FUNCTION sso_providers.guard_directory_sync_pending_original() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $custody$
BEGIN
 IF NEW.pending_batch IS NULL THEN
  NEW.pending_original=NULL;
 ELSIF NEW.pending_original IS NOT NULL AND octet_length(NEW.pending_original) NOT BETWEEN 1 AND 1116205 THEN
  RAISE EXCEPTION 'directory sync original exceeds custody bound' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND OLD.pending_original IS NOT NULL AND NEW.pending_batch IS NOT NULL
  AND (NEW.pending_batch IS DISTINCT FROM OLD.pending_batch OR NEW.pending_original IS DISTINCT FROM OLD.pending_original) THEN
  RAISE EXCEPTION 'directory sync original cannot be replaced' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$custody$;
CREATE TRIGGER sso_directory_sync_pending_original_guard
 BEFORE INSERT OR UPDATE ON sso_providers.directory_sync_generations FOR EACH ROW
 EXECUTE FUNCTION sso_providers.guard_directory_sync_pending_original();`
