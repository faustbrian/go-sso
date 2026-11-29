package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionRoleProjectionMigrationSource opts native provider deletion
// into the organization-owned deletion projector. Install after the unchanged
// ProviderRoleSourceMigrationSource, ProviderDeletionMigrationSource's table
// expansion, and organization's provider-role-source deletion expansion. This
// is explicit migration composition, not an organization-service deployment.
//
// Admission requires an existing provider, its exact next metadata version,
// and unchanged identity and effective mapping. The new version and cascade
// reach the deletion projector instead of the ordinary projector in the same
// transaction. Later cleanup of the retained tombstone does not project again.
// Unmarked providers retain the installed mixed-binary projection behavior.
//
// Installation changes only the trigger and its function, with a five-second
// transactional lock timeout; it does not rewrite or backfill provider rows.
// A code rollback retains this schema fence. No down migration is offered.
type ProviderDeletionRoleProjectionMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = ProviderDeletionRoleProjectionMigrationSource{}

// Load returns the forward-only opt-in history without performing I/O.
// Invalid or canceled calls return no partial history.
func (s ProviderDeletionRoleProjectionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "sso_provider_deletion_role_projection", migrations.TransactionModeDefault, providerDeletionRoleProjectionSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{migration}, nil
}

// Replace only the forward projection body and trigger subscription. Including
// the marker in UPDATE OF prevents an already-disabled provider's admission
// from bypassing the deletion projector when no ordinary column was named.
const providerDeletionRoleProjectionSQL = `SET LOCAL lock_timeout='5s';
CREATE OR REPLACE FUNCTION sso_providers.project_provider_role_source_change() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $project$
BEGIN
  IF TG_OP='DELETE' THEN
    PERFORM organization.project_provider_role_source(OLD.tenant_id,OLD.organization_id,OLD.provider_id,
      OLD.metadata_version,COALESCE(OLD.metadata_mapping_version,OLD.mapping_version),false);
    RETURN OLD;
  END IF;
  IF NEW.deletion_cascade_id IS NOT NULL THEN
    IF TG_OP='INSERT' THEN
      RAISE EXCEPTION 'provider deletion requires an existing authority epoch'
        USING ERRCODE='23514', CONSTRAINT='providers_deletion_projection_admission';
    END IF;
    IF OLD.deletion_cascade_id IS NOT NULL THEN
      RETURN NEW;
    END IF;
    IF OLD.metadata_version<1 OR NEW.metadata_version<>OLD.metadata_version+1
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
       OR COALESCE(NEW.metadata_mapping_version,NEW.mapping_version) IS DISTINCT FROM COALESCE(OLD.metadata_mapping_version,OLD.mapping_version) THEN
      RAISE EXCEPTION 'provider deletion requires the exact successor of its unchanged source'
        USING ERRCODE='23514', CONSTRAINT='providers_deletion_projection_admission';
    END IF;
    PERFORM organization.project_provider_role_source_deletion(NEW.tenant_id,NEW.organization_id,NEW.provider_id,
      NEW.metadata_version,COALESCE(NEW.metadata_mapping_version,NEW.mapping_version),NEW.deletion_cascade_id);
    RETURN NEW;
  END IF;
  IF TG_OP='UPDATE' THEN
    IF NEW.enabled=OLD.enabled AND NEW.metadata_version=OLD.metadata_version
       AND COALESCE(NEW.metadata_mapping_version,NEW.mapping_version)=COALESCE(OLD.metadata_mapping_version,OLD.mapping_version) THEN
      RETURN NEW;
    END IF;
  END IF;
  PERFORM organization.project_provider_role_source(NEW.tenant_id,NEW.organization_id,NEW.provider_id,
    NEW.metadata_version,COALESCE(NEW.metadata_mapping_version,NEW.mapping_version),NEW.enabled);
  RETURN NEW;
END;
$project$;
DROP TRIGGER provider_role_source_change ON sso_providers.providers;
CREATE TRIGGER provider_role_source_change
AFTER INSERT OR UPDATE OF enabled,metadata_version,metadata_mapping_version,mapping_version,deletion_cascade_id OR DELETE
ON sso_providers.providers FOR EACH ROW EXECUTE FUNCTION sso_providers.project_provider_role_source_change();`
