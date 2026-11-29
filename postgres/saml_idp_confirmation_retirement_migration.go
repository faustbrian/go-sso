package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// SAMLIDPConfirmationRetirementMigrationSource adds a terminal state distinct
// from successful confirmation. Apply both versions after the confirmation
// table exists and before enabling the retirement operation. Running older
// writers can still insert and complete pending rows. Keep this expansion on
// rollback: retired browser custody cannot be reconstructed.
type SAMLIDPConfirmationRetirementMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SAMLIDPConfirmationRetirementMigrationSource{}

// Load returns a metadata-only expansion and a separate constraint validation.
// Both versions are caller-selected, unused, and strictly ordered.
func (s SAMLIDPConfirmationRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_saml_idp_confirmation_retirement", migrations.TransactionModeDefault, samlIDPConfirmationRetirementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_saml_idp_confirmation_retirement_validate", migrations.TransactionModeDefault, samlIDPConfirmationRetirementValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const samlIDPConfirmationRetirementSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_idp_confirmations
 ADD COLUMN retired_at timestamptz,
 ADD COLUMN retirement_command_id bytea,
 DROP CONSTRAINT saml_idp_confirmation_custody_check,
 ADD CONSTRAINT saml_idp_confirmation_custody_check CHECK (
  (retired_at IS NULL AND retirement_command_id IS NULL AND (
    (completed_at IS NULL AND completion_command_id IS NULL AND binding_envelope IS NOT NULL
     AND confirmation_key_version IS NOT NULL AND browser_digest IS NOT NULL AND form_digest IS NOT NULL AND browser_digest<>form_digest)
    OR (completed_at IS NOT NULL AND completion_command_id IS NOT NULL AND binding_envelope IS NULL
     AND confirmation_key_version IS NULL AND browser_digest IS NULL AND form_digest IS NULL)
  ))
  OR (retired_at IS NOT NULL AND isfinite(retired_at) AND retired_at>=issued_at
   AND retirement_command_id IS NOT NULL AND octet_length(retirement_command_id)=16
   AND retirement_command_id<>confirmation_id AND retirement_command_id<>decode(repeat('00',16),'hex')
   AND completed_at IS NULL AND completion_command_id IS NULL AND binding_envelope IS NULL
   AND confirmation_key_version IS NULL AND browser_digest IS NULL AND form_digest IS NULL)
 ) NOT VALID;
CREATE OR REPLACE FUNCTION sso_providers.guard_saml_idp_confirmation() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.completed_at IS NULL AND NEW.retired_at IS NULL THEN RETURN NEW; END IF;
 ELSIF OLD.completed_at IS NULL AND OLD.retired_at IS NULL
   AND (NEW.completed_at IS NOT NULL OR NEW.retired_at IS NOT NULL)
   AND (NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.user_id,NEW.confirmation_id,NEW.issued_at,NEW.expires_at)
    IS NOT DISTINCT FROM (OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.user_id,OLD.confirmation_id,OLD.issued_at,OLD.expires_at) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='saml confirmation custody is immutable';
END;
$$;`

const samlIDPConfirmationRetirementValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_idp_confirmations
 VALIDATE CONSTRAINT saml_idp_confirmation_custody_check;`
