package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionMigrationSource adds a permanent provider tombstone. Apply
// both entries after ProviderEnableMigrationSource, before selecting a native
// deletion writer. Installation does not disable existing providers, admit a
// deletion, or establish completion of any external cleanup.
//
// Version expands the table without a rewrite. ValidationVersion validates
// the constraint in a separate transaction. Choose unused positive history
// versions in that order. A code rollback retains admitted tombstones and
// prevents older binaries from re-enabling them. No down migration is offered.
type ProviderDeletionMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionMigrationSource{}

// Load returns the exact forward-only history without performing I/O. Invalid
// or canceled calls return no partial history.
func (s ProviderDeletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "sso_provider_deletion_tombstone", migrations.TransactionModeDefault, providerDeletionSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "sso_provider_deletion_validate", migrations.TransactionModeDefault, providerDeletionValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expansion, validation}, nil
}

// Preserve only the admitted identity and denial. Later cleanup must remain
// free to remove independently owned credentials without erasing the fence.
// A plain nullable bytea is metadata-only for already populated providers.
const providerDeletionSQL = `SET LOCAL lock_timeout='5s';
CREATE FUNCTION sso_providers.keep_provider_deletion_tombstone() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP = 'DELETE' THEN
  RAISE EXCEPTION 'retired provider identity is retained' USING ERRCODE='23514', CONSTRAINT='providers_deletion_tombstone_guard';
 END IF;
 IF NEW.deletion_cascade_id IS DISTINCT FROM OLD.deletion_cascade_id
  OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
  OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
  OR NEW.provider_id IS DISTINCT FROM OLD.provider_id THEN
  RAISE EXCEPTION 'retired provider identity is immutable' USING ERRCODE='23514', CONSTRAINT='providers_deletion_tombstone_guard';
 END IF;
 -- Old metadata and credential writers advance this revision even when a
 -- provider is disabled. A deletion tombstone must not admit that successor.
 -- Keep the independent enablement CHECK in charge when enabled is requested.
 IF NOT NEW.enabled AND (
  NEW.metadata_version IS DISTINCT FROM OLD.metadata_version
  OR NEW.metadata_mapping_version IS DISTINCT FROM OLD.metadata_mapping_version
  OR NEW.mapping_version IS DISTINCT FROM OLD.mapping_version
 ) THEN
  RAISE EXCEPTION 'retired provider revision is immutable' USING ERRCODE='23514', CONSTRAINT='providers_deletion_tombstone_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
ALTER TABLE sso_providers.providers
 ADD COLUMN deletion_cascade_id bytea,
 ADD COLUMN deletion_legal_hold boolean NOT NULL DEFAULT false,
 ADD COLUMN deletion_legal_hold_version numeric(20,0) NOT NULL DEFAULT 1,
 ADD CONSTRAINT providers_deletion_denial_check CHECK (
  deletion_legal_hold_version BETWEEN 1 AND 18446744073709551615 AND
  (deletion_cascade_id IS NULL OR (
    NOT enabled AND octet_length(deletion_cascade_id)=16 AND deletion_cascade_id<>decode(repeat('00',16),'hex')
  ))
 ) NOT VALID;
CREATE TRIGGER providers_deletion_tombstone_guard
 BEFORE UPDATE OR DELETE ON sso_providers.providers
 FOR EACH ROW WHEN (OLD.deletion_cascade_id IS NOT NULL)
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_tombstone();`

const providerDeletionValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.providers VALIDATE CONSTRAINT providers_deletion_denial_check;`
