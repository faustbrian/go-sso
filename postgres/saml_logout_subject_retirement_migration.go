package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// SAMLLogoutSubjectRetirementMigrationSource adds a terminal state for
// SAML logout subject custody. Apply after SAMLLogoutSubjectMigrationSource
// and before opting into subject retirement. It preserves the original
// issuance anchor and adds no backfill. Keep both steps on code rollback.
type SAMLLogoutSubjectRetirementMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SAMLLogoutSubjectRetirementMigrationSource{}

// Load returns the metadata-only expansion and separate validation. The
// caller selects two unused, strictly ordered migration versions.
func (s SAMLLogoutSubjectRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_saml_logout_subject_retirement", migrations.TransactionModeDefault, samlLogoutSubjectRetirementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_saml_logout_subject_retirement_validate", migrations.TransactionModeDefault, samlLogoutSubjectRetirementValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const samlLogoutSubjectRetirementSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_logout_subjects
 ADD COLUMN retired_at timestamptz,
 ADD COLUMN retirement_command_id bytea,
 ADD COLUMN retirement_cascade_id bytea,
 ADD COLUMN local_logout_command_id bytea,
 ALTER COLUMN match_key_version DROP NOT NULL,
 ALTER COLUMN subject_digest DROP NOT NULL,
 ALTER COLUMN subject_envelope DROP NOT NULL,
 ADD CONSTRAINT saml_logout_subject_custody_check CHECK (
   (retired_at IS NULL AND retirement_command_id IS NULL AND retirement_cascade_id IS NULL AND local_logout_command_id IS NULL
    AND match_key_version IS NOT NULL AND subject_digest IS NOT NULL AND subject_envelope IS NOT NULL)
   OR (retired_at IS NOT NULL AND isfinite(retired_at) AND retired_at>=issued_at
    AND retirement_command_id IS NOT NULL AND octet_length(retirement_command_id)=16
    AND retirement_cascade_id IS NOT NULL AND octet_length(retirement_cascade_id)=16
    AND local_logout_command_id IS NOT NULL AND octet_length(local_logout_command_id)=16
    AND local_logout_command_id<>issuance_command_id
    AND retirement_command_id<>issuance_command_id AND retirement_command_id<>local_logout_command_id
    AND match_key_version IS NULL AND subject_digest IS NULL AND session_index_digest IS NULL AND subject_envelope IS NULL)
 ) NOT VALID;
CREATE FUNCTION sso_providers.guard_saml_logout_subject_retirement() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.retired_at IS NULL THEN RETURN NEW; END IF;
 ELSIF OLD.retired_at IS NULL AND NEW.retired_at IS NOT NULL
   AND (NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.user_id,NEW.session_id,NEW.family_id,
        NEW.issuance_command_id,NEW.issuance_purpose,NEW.issued_at,NEW.expires_at)
    IS NOT DISTINCT FROM (OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.user_id,OLD.session_id,OLD.family_id,
        OLD.issuance_command_id,OLD.issuance_purpose,OLD.issued_at,OLD.expires_at) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='saml logout subject custody is immutable';
END;
$$;
CREATE TRIGGER guard_saml_logout_subject_retirement BEFORE INSERT OR UPDATE ON sso_providers.saml_logout_subjects
 FOR EACH ROW EXECUTE FUNCTION sso_providers.guard_saml_logout_subject_retirement();`

const samlLogoutSubjectRetirementValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_logout_subjects VALIDATE CONSTRAINT saml_logout_subject_custody_check;`
