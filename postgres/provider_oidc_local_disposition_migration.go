package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderOIDCLocalDispositionMigrationSource expands the existing native vault
// row with a local-only erased-custody tombstone. It does not erase any token,
// select a writer or assert a remote revocation/deletion outcome. Install after
// the native token vault and provider-deletion cascade histories. Expansion and
// validation must commit separately before selecting a disposition writer.
// Existing OAuth grants retain their ciphertext and refresh/revoke contracts.
// Rollback retains this forward history; no destructive down SQL is provided.
type ProviderOIDCLocalDispositionMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderOIDCLocalDispositionMigrationSource{}

// Load returns the explicit same-row expansion and validation without I/O.
// Versions must be unused positive identities in increasing signed-64-bit order.
func (s ProviderOIDCLocalDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_oidc_local_token_disposition", migrations.TransactionModeDefault,
		providerOIDCLocalDispositionSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_oidc_local_token_disposition_validate", migrations.TransactionModeDefault,
		providerOIDCLocalDispositionValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

// One atomic ALTER preserves the original ciphertext bounds for retained rows.
// NULL is admissible only for a complete local OIDC tombstone. Native command
// and cascade references retain existing owners rather than creating a ledger.
const providerOIDCLocalDispositionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_login_token_sets
 ADD COLUMN local_disposition text COLLATE "C" NOT NULL DEFAULT 'retained',
 ADD COLUMN local_disposition_cascade_id bytea,
 ADD COLUMN local_disposition_generation identity.version,
 ADD COLUMN local_disposition_command_id bytea,
 ADD COLUMN local_disposition_purpose text COLLATE "C" NOT NULL
  DEFAULT 'identity.sso.provider-deletion.erase-oidc-token-local',
 ADD COLUMN local_disposition_at timestamptz,
 ADD COLUMN local_disposition_ciphertext_digest bytea,
 DROP CONSTRAINT provider_login_token_sets_token_ciphertext_check,
 ALTER COLUMN token_ciphertext DROP NOT NULL,
 ADD CONSTRAINT provider_login_token_sets_local_disposition_check CHECK (
 local_disposition_purpose='identity.sso.provider-deletion.erase-oidc-token-local'
 AND ((local_disposition='retained' AND token_ciphertext IS NOT NULL
   AND octet_length(token_ciphertext) BETWEEN 1 AND 65536
   AND local_disposition_cascade_id IS NULL AND local_disposition_generation IS NULL
   AND local_disposition_command_id IS NULL AND local_disposition_at IS NULL
   AND local_disposition_ciphertext_digest IS NULL)
  OR (local_disposition='erased-local' AND origin_operation='identity.sso.oidc-callback'
   AND token_version=1 AND token_ciphertext IS NULL
   AND local_disposition_cascade_id IS NOT NULL AND octet_length(local_disposition_cascade_id)=16
   AND local_disposition_generation IS NOT NULL AND local_disposition_generation=1
   AND local_disposition_command_id IS NOT NULL AND octet_length(local_disposition_command_id)=16
   AND local_disposition_command_id<>origin_command_id
   AND local_disposition_at IS NOT NULL AND isfinite(local_disposition_at)
   AND local_disposition_ciphertext_digest IS NOT NULL AND octet_length(local_disposition_ciphertext_digest)=32))
 ) NOT VALID,
 ADD CONSTRAINT provider_login_token_sets_local_disposition_cascade_fk
  FOREIGN KEY(local_disposition_cascade_id,local_disposition_generation)
  REFERENCES sso_providers.provider_deletion_cascades(cascade_id,generation) NOT VALID,
 ADD CONSTRAINT provider_login_token_sets_local_disposition_command_fk
  FOREIGN KEY(tenant_id,local_disposition_purpose,local_disposition_command_id)
  REFERENCES identity.commands(tenant_id,purpose,command_id) NOT VALID;

CREATE FUNCTION sso_providers.keep_oidc_local_token_disposition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.local_disposition<>'retained' THEN
   RAISE EXCEPTION 'new token custody must begin retained';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.origin_operation<>'identity.sso.oidc-callback' THEN
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  IF NEW.local_disposition<>'retained' OR NEW.origin_operation<>OLD.origin_operation THEN
   RAISE EXCEPTION 'local OIDC disposition cannot adopt another protocol';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'local OIDC custody must retain its original row';
 END IF;
 IF OLD.local_disposition='erased-local' THEN
  IF NEW IS DISTINCT FROM OLD THEN
   RAISE EXCEPTION 'local OIDC disposition is terminal';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW IS NOT DISTINCT FROM OLD THEN RETURN NEW; END IF;
 IF NEW.local_disposition<>'erased-local'
  OR (to_jsonb(NEW)-ARRAY['token_ciphertext','local_disposition','local_disposition_cascade_id',
   'local_disposition_generation','local_disposition_command_id','local_disposition_at',
   'local_disposition_ciphertext_digest']) IS DISTINCT FROM
   (to_jsonb(OLD)-ARRAY['token_ciphertext','local_disposition','local_disposition_cascade_id',
   'local_disposition_generation','local_disposition_command_id','local_disposition_at',
   'local_disposition_ciphertext_digest'])
  OR NEW.local_disposition_ciphertext_digest IS DISTINCT FROM sha256(OLD.token_ciphertext) THEN
  RAISE EXCEPTION 'invalid local OIDC token disposition';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER keep_oidc_local_token_disposition
 BEFORE INSERT OR UPDATE OR DELETE ON sso_providers.provider_login_token_sets
 FOR EACH ROW EXECUTE FUNCTION sso_providers.keep_oidc_local_token_disposition();`

const providerOIDCLocalDispositionValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_login_token_sets
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_check,
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_cascade_fk,
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_command_fk;`
