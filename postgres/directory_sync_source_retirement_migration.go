package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// DirectorySyncSourceRetirementMigrationSource adds immutable retirement proof
// for one exact tenant, organization, provider and connection, and fences future
// generation admission, including older INSERT writers and source-key updates.
// Install at an unused Version after DirectorySyncGenerationMigrationSource,
// before selecting a source-retirement finalizer. No provider or generation
// history is changed, and code rollback must retain the table and its guards.
//
// The finalizer must first lock the exact existing provider FOR NO KEY UPDATE,
// prove that no generation of the source is running, reconciling or canceling
// across all provider and mapping versions, and insert its proof in the same
// authoritative Work. This migration does not implement that command.
//
// Guarded writes require READ COMMITTED, as used by the native identity Work.
// REPEATABLE READ and SERIALIZABLE fail closed because a provider row lock alone
// cannot refresh their earlier snapshot after waiting for committed retirement.
// Retention guards protect ordinary DML, not roles allowed to disable triggers
// or alter/drop schema objects. Installation takes bounded metadata locks and
// provides no backfill or destructive down migration.
type DirectorySyncSourceRetirementMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = DirectorySyncSourceRetirementMigrationSource{}

// Load returns one detached, forward-only transactional declaration without I/O.
func (s DirectorySyncSourceRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "sso_directory_sync_source_retirements",
		migrations.TransactionModeDefault, directorySyncSourceRetirementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

// Cascade and applied-command encodings match SCIM's deletion-audit checkpoint:
// canonical unpadded base64url of a nonzero 16-byte identity. A local composite
// FK supplies provider ownership; there is deliberately no cross-owner FK or
// second source registry. The source's primary key permanently fences every
// subsequent generation, not only the provider/mapping versions being retired.
// The VOLATILE guard's separate queries refresh the READ COMMITTED snapshot
// after the provider lock wait; see https://www.postgresql.org/docs/current/xfunc-volatility.html.
const directorySyncSourceRetirementSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE sso_providers.directory_sync_source_retirements (
 tenant_id text COLLATE "C" NOT NULL CHECK(octet_length(tenant_id) BETWEEN 1 AND 128),
 organization_id text COLLATE "C" NOT NULL CHECK(octet_length(organization_id) BETWEEN 1 AND 128),
 provider_id text COLLATE "C" NOT NULL CHECK(octet_length(provider_id) BETWEEN 1 AND 128),
 connection_id text COLLATE "C" NOT NULL CHECK(octet_length(connection_id) BETWEEN 1 AND 128),
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id<>repeat('A',22)),
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 applied_command_id text COLLATE "C" NOT NULL UNIQUE CHECK(applied_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND applied_command_id<>repeat('A',22)),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 PRIMARY KEY(tenant_id,organization_id,provider_id,connection_id),
 UNIQUE(cascade_id,generation),
 FOREIGN KEY(tenant_id,organization_id,provider_id) REFERENCES sso_providers.providers(tenant_id,organization_id,provider_id)
);
CREATE FUNCTION sso_providers.keep_directory_sync_source_retirements() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $retention$
BEGIN
 RAISE EXCEPTION 'directory sync source retirement is immutable'
  USING ERRCODE='23514', CONSTRAINT='sso_directory_sync_source_retirements_immutable';
END;
$retention$;
CREATE TRIGGER sso_directory_sync_source_retirements_immutable
 BEFORE UPDATE OR DELETE ON sso_providers.directory_sync_source_retirements FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_directory_sync_source_retirements();
CREATE TRIGGER sso_directory_sync_source_retirements_truncate_guard
 BEFORE TRUNCATE ON sso_providers.directory_sync_source_retirements FOR EACH STATEMENT
 EXECUTE FUNCTION sso_providers.keep_directory_sync_source_retirements();
CREATE FUNCTION sso_providers.require_directory_sync_source_not_retired() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $admission$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'directory sync source admission requires read committed isolation'
   USING ERRCODE='0A000', CONSTRAINT='sso_directory_sync_source_retirement_isolation';
 END IF;
 PERFORM 1 FROM sso_providers.providers
 WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id FOR SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'directory sync source provider is unavailable'
   USING ERRCODE='23503', CONSTRAINT='sso_directory_sync_source_retirement_provider';
 END IF;
 IF EXISTS (SELECT FROM sso_providers.directory_sync_source_retirements
  WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id
   AND provider_id=NEW.provider_id AND connection_id=NEW.connection_id) THEN
  RAISE EXCEPTION 'retired directory sync source cannot admit a generation'
   USING ERRCODE='23514', CONSTRAINT='sso_directory_sync_source_retirement_guard';
 END IF;
 RETURN NEW;
END;
$admission$;
CREATE TRIGGER sso_directory_sync_source_retirement_guard
 BEFORE INSERT OR UPDATE OF tenant_id,organization_id,provider_id,connection_id ON sso_providers.directory_sync_generations
 FOR EACH ROW EXECUTE FUNCTION sso_providers.require_directory_sync_source_not_retired();`
