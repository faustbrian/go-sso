package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionSourceManifestMigrationSource installs the frozen
// protocol and required source-stream set for native provider-deletion session
// settlement. Apply after ProviderDeletionAdmissionMigrationSource and before
// enabling the native manifest writer or reader. Version is a caller-selected
// unused positive migration version within the ledger's signed 64-bit range.
//
// Installation creates an empty append-only table, without backfilling legacy
// cascades or assuming a source profile for them. Profile version 1 freezes SP
// issuance for OIDC/OAuth2 and both SP and IdP issuance for SAML; settlement must
// not reinterpret an admitted generation using later process configuration.
// The table depends only on the admitted identity/session consumer, not on
// optional protocol source tables, progress or revocation-link installation.
//
// This source performs bounded-lock transactional metadata changes, with no
// source scan, data rewrite or destructive down migration. Reverting application
// code retains committed manifests. The caller owns migration execution and
// must install the schema before selecting manifest-consuming application code.
type ProviderDeletionSessionSourceManifestMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = ProviderDeletionSessionSourceManifestMigrationSource{}

// Load returns one forward-only history entry without I/O or side effects.
// Nil context or an invalid version returns sso.ErrInvalidInput; an already
// canceled context returns its error. Neither failure returns partial history.
// Existing schema objects are installation errors, not silently adopted state.
func (s ProviderDeletionSessionSourceManifestMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "sso_provider_deletion_session_source_manifest", migrations.TransactionModeDefault, providerDeletionSessionSourceManifestSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

// The generation's source-set snapshot shares the lifecycle consumer's exact
// identity. The retained row prevents configuration changes or retries from
// narrowing the generation's closure set (LIFECYCLE_CASCADES: cascade generation).
const providerDeletionSessionSourceManifestSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE sso_providers.provider_deletion_session_source_manifests (
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session' CHECK(consumer_id='identity/session'),
 profile_version smallint NOT NULL CHECK(profile_version=1),
 protocol text COLLATE "C" NOT NULL,
 required_streams smallint NOT NULL,
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation,consumer_id) REFERENCES sso_providers.provider_deletion_consumers(cascade_id,generation,consumer_id),
 CHECK((protocol IN ('oidc','oauth2') AND required_streams=1) OR
  (protocol='saml' AND required_streams=3))
);
CREATE FUNCTION sso_providers.keep_provider_deletion_session_source_manifest() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'provider deletion session source manifests are immutable'
  USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_source_manifest_guard';
END;
$guard$;
CREATE TRIGGER provider_deletion_session_source_manifest_guard
 BEFORE UPDATE OR DELETE ON sso_providers.provider_deletion_session_source_manifests FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_source_manifest();`
