package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderTokenErasureMigrationSource lets any retained enterprise token set,
// OIDC or OAuth 2.0 and any token version or credential generation, become a
// terminal crypto-erased tombstone: the ciphertext is removed and the row,
// with its user, account, provider and origin linkage, is kept. The erasure
// records why (unlinked, user-anonymized or provider-deleted), its 16-byte
// source identity, when, and the erased ciphertext's SHA-256. It erases
// nothing itself and selects no writer.
//
// Install after ProviderOIDCLocalDispositionMigrationSource; the introducing
// step refuses to run without it. The expansion replaces only the
// local-disposition CHECK (re-added NOT VALID, with the original retained and
// erased-local branches unchanged) and the disposition trigger function; the
// validation step validates the new constraints and must commit separately
// before an erasure writer is selected. It is independent of the OAuth 2.0
// protocol, grant fence, refresh and revocation histories, which may be
// installed before or after it. Rollback retains this forward history.
type ProviderTokenErasureMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderTokenErasureMigrationSource{}

// Load returns the expansion and validation without I/O. Versions must be
// unused positive identities in increasing signed-64-bit order.
func (s ProviderTokenErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_provider_token_erasure", migrations.TransactionModeDefault, providerTokenErasureSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_provider_token_erasure_validate", migrations.TransactionModeDefault, providerTokenErasureValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const providerTokenErasureSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF to_regprocedure('sso_providers.keep_oidc_local_token_disposition()') IS NULL OR NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_login_token_sets'::regclass
   AND conname='provider_login_token_sets_local_disposition_check') THEN
  RAISE EXCEPTION 'install ProviderOIDCLocalDispositionMigrationSource before ProviderTokenErasureMigrationSource';
 END IF;
END $$;
ALTER TABLE sso_providers.provider_login_token_sets
 ADD COLUMN erasure_reason text COLLATE "C",
 ADD COLUMN erasure_source bytea,
 ADD COLUMN erasure_at timestamptz,
 ADD COLUMN erasure_ciphertext_digest bytea,
 DROP CONSTRAINT provider_login_token_sets_local_disposition_check,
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
   AND local_disposition_ciphertext_digest IS NOT NULL AND octet_length(local_disposition_ciphertext_digest)=32)
  OR (local_disposition='erased' AND token_ciphertext IS NULL
   AND local_disposition_cascade_id IS NULL AND local_disposition_generation IS NULL
   AND local_disposition_command_id IS NULL AND local_disposition_at IS NULL
   AND local_disposition_ciphertext_digest IS NULL))
 ) NOT VALID,
 ADD CONSTRAINT provider_login_token_sets_erasure_check CHECK (
  (local_disposition='erased' AND erasure_reason IN ('unlinked','user-anonymized','provider-deleted')
   AND erasure_source IS NOT NULL AND octet_length(erasure_source)=16
   AND erasure_at IS NOT NULL AND isfinite(erasure_at)
   AND erasure_ciphertext_digest IS NOT NULL AND octet_length(erasure_ciphertext_digest)=32)
  OR (local_disposition<>'erased' AND erasure_reason IS NULL AND erasure_source IS NULL
   AND erasure_at IS NULL AND erasure_ciphertext_digest IS NULL)
 ) NOT VALID;

CREATE OR REPLACE FUNCTION sso_providers.keep_oidc_local_token_disposition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.local_disposition<>'retained' THEN
   RAISE EXCEPTION 'new token custody must begin retained';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND OLD.local_disposition='retained' AND NEW.local_disposition='erased' THEN
  IF (to_jsonb(NEW)-ARRAY['token_ciphertext','local_disposition','erasure_reason','erasure_source',
    'erasure_at','erasure_ciphertext_digest']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['token_ciphertext','local_disposition','erasure_reason','erasure_source',
    'erasure_at','erasure_ciphertext_digest'])
   OR NEW.erasure_ciphertext_digest IS DISTINCT FROM sha256(OLD.token_ciphertext) THEN
   RAISE EXCEPTION 'invalid enterprise token erasure';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.local_disposition='erased' THEN
  IF TG_OP='DELETE' THEN
   RAISE EXCEPTION 'erased enterprise token custody must retain its original row';
  END IF;
  IF NEW IS DISTINCT FROM OLD THEN
   RAISE EXCEPTION 'enterprise token erasure is terminal';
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
END $$;`

const providerTokenErasureValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_login_token_sets
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_check,
 VALIDATE CONSTRAINT provider_login_token_sets_erasure_check;`
