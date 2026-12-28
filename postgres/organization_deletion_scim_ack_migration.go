package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// OrganizationDeletionSCIMAcknowledgementMigrationSource adds the storage the
// organization deletion service actor's SCIM deletion acknowledgement needs
// beside DirectorySyncSourceRetirementMigrationSource: the immutable proof
// that a deleted organization's SCIM connection had no directory source, and
// the guards that keep that fact true. Install at an unused Version after
// DirectorySyncSourceRetirementMigrationSource.
//
// A connection has a directory source exactly when its organization has an
// SSO provider with the connection's provider ID. The acknowledgement and any
// provider insert, or provider key change, serialize on one transaction
// advisory lock per (tenant, organization, provider), whose key
// sso_providers.directory_source_lock_key defines once for both. After the
// lock each re-reads the other's table in a separate statement, so under READ
// COMMITTED exactly one of a concurrent provider insert and an absent-source
// acknowledgement commits. A provider whose key has an absent-source proof
// can never be created, and no generation can start for its connection.
// Guarded writes require READ COMMITTED, as the native identity Work uses.
// Installation provides no backfill or destructive down migration.
type OrganizationDeletionSCIMAcknowledgementMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = OrganizationDeletionSCIMAcknowledgementMigrationSource{}

// Load returns one detached, forward-only transactional declaration without I/O.
func (s OrganizationDeletionSCIMAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "sso_organization_deletion_scim_acknowledgements",
		migrations.TransactionModeDefault, organizationDeletionSCIMAcknowledgementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

// The absent-source table mirrors directory_sync_source_retirements without
// its provider foreign key, since its fact is that no provider exists. The
// guard functions are VOLATILE (the default), so each statement after the
// advisory lock wait reads a fresh READ COMMITTED snapshot.
const organizationDeletionSCIMAcknowledgementSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE FUNCTION sso_providers.directory_source_lock_key(tenant text, organization text, provider text) RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog AS $key$
 SELECT pg_catalog.hashtextextended('sso-directory-source:'||tenant||'/'||organization||'/'||provider, 0)
$key$;
CREATE TABLE sso_providers.directory_sync_absent_source_acknowledgements (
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
 UNIQUE(cascade_id,generation)
);
CREATE FUNCTION sso_providers.keep_directory_sync_absent_source_acknowledgements() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $retention$
BEGIN
 RAISE EXCEPTION 'directory sync absent source acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='sso_directory_sync_absent_source_acknowledgements_immutable';
END;
$retention$;
CREATE TRIGGER sso_directory_sync_absent_source_acknowledgements_immutable
 BEFORE UPDATE OR DELETE ON sso_providers.directory_sync_absent_source_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_directory_sync_absent_source_acknowledgements();
CREATE TRIGGER sso_directory_sync_absent_source_acknowledgements_truncate_guard
 BEFORE TRUNCATE ON sso_providers.directory_sync_absent_source_acknowledgements FOR EACH STATEMENT
 EXECUTE FUNCTION sso_providers.keep_directory_sync_absent_source_acknowledgements();
CREATE FUNCTION sso_providers.require_directory_source_not_absent() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $absent$
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'directory source admission requires read committed isolation'
   USING ERRCODE='0A000', CONSTRAINT='sso_directory_absent_source_isolation';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(sso_providers.directory_source_lock_key(NEW.tenant_id::text, NEW.organization_id::text, NEW.provider_id::text));
 IF EXISTS (SELECT FROM sso_providers.directory_sync_absent_source_acknowledgements
  WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id) THEN
  RAISE EXCEPTION 'a directory source whose absence was acknowledged cannot be created'
   USING ERRCODE='23514', CONSTRAINT='sso_directory_absent_source_guard';
 END IF;
 RETURN NEW;
END;
$absent$;
CREATE TRIGGER sso_directory_absent_source_guard
 BEFORE INSERT OR UPDATE OF tenant_id,organization_id,provider_id ON sso_providers.providers
 FOR EACH ROW EXECUTE FUNCTION sso_providers.require_directory_source_not_absent();
CREATE FUNCTION sso_providers.require_directory_sync_generation_source_not_absent() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $generation$
BEGIN
 IF EXISTS (SELECT FROM sso_providers.directory_sync_absent_source_acknowledgements
  WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id
   AND provider_id=NEW.provider_id AND connection_id=NEW.connection_id) THEN
  RAISE EXCEPTION 'a connection whose directory source absence was acknowledged cannot admit a generation'
   USING ERRCODE='23514', CONSTRAINT='sso_directory_sync_absent_source_generation_guard';
 END IF;
 RETURN NEW;
END;
$generation$;
CREATE TRIGGER sso_directory_sync_absent_source_generation_guard
 BEFORE INSERT OR UPDATE OF tenant_id,organization_id,provider_id,connection_id ON sso_providers.directory_sync_generations
 FOR EACH ROW EXECUTE FUNCTION sso_providers.require_directory_sync_generation_source_not_absent();`
