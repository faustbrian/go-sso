package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// SAMLLogoutRequestRetirementMigrationSource adds terminal retirement for
// outbound SAML request custody. Apply both versions after the request
// and response migrations and before selecting request retirement.
// Existing writers can still insert live requests. The original request key
// and any immutable response receipt remain intact; only the encrypted request
// envelope can be cleared. Keep this expansion on code rollback because cleared
// custody cannot be reconstructed. No destructive down migration is provided.
type SAMLLogoutRequestRetirementMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SAMLLogoutRequestRetirementMigrationSource{}

// Load returns a metadata-only expansion and separate constraint validation.
// The caller selects two unused, strictly ordered migration versions. Both
// steps bound lock acquisition; no request rows are rewritten or backfilled.
func (s SAMLLogoutRequestRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	expand, err := migrations.NewMigration(s.Version, "sso_saml_logout_request_retirement", migrations.TransactionModeDefault, samlLogoutRequestRetirementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_saml_logout_request_retirement_validate", migrations.TransactionModeDefault, samlLogoutRequestRetirementValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

// Command and cascade correlations use identity's nonzero random128 profile.
// The original request expiry bounds provider responses, not later cleanup.
// Retirement uses the database clock; issuance uses the router clock.
// Retaining the parent row also retains the response receipt's foreign key;
// this expansion changes neither receipt ownership nor DELETE behavior.
const samlLogoutRequestRetirementSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_logout_requests
 ADD COLUMN retired_at timestamptz,
 ADD COLUMN retirement_command_id bytea,
 ADD COLUMN retirement_cascade_id bytea,
 ALTER COLUMN request_envelope DROP NOT NULL,
 ADD CONSTRAINT saml_logout_request_custody_check CHECK (
   (retired_at IS NULL AND retirement_command_id IS NULL AND retirement_cascade_id IS NULL
    AND request_envelope IS NOT NULL)
   OR (retired_at IS NOT NULL AND isfinite(retired_at)
    AND retirement_command_id IS NOT NULL AND octet_length(retirement_command_id)=16
    AND retirement_command_id<>decode(repeat('00',16),'hex') AND retirement_command_id<>start_command_id
    AND retirement_cascade_id IS NOT NULL AND octet_length(retirement_cascade_id)=16
    AND retirement_cascade_id<>decode(repeat('00',16),'hex')
    AND request_envelope IS NULL)
 ) NOT VALID;
CREATE FUNCTION sso_providers.guard_saml_logout_request_retirement() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.retired_at IS NULL THEN RETURN NEW; END IF;
 ELSIF OLD.retired_at IS NULL AND NEW.retired_at IS NOT NULL
   AND (NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.request_id,
        NEW.start_command_id,NEW.start_purpose,NEW.issued_at,NEW.expires_at)
    IS NOT DISTINCT FROM (OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.request_id,
        OLD.start_command_id,OLD.start_purpose,OLD.issued_at,OLD.expires_at) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='saml logout request custody is immutable';
END;
$$;
CREATE TRIGGER guard_saml_logout_request_retirement BEFORE INSERT OR UPDATE ON sso_providers.saml_logout_requests
 FOR EACH ROW EXECUTE FUNCTION sso_providers.guard_saml_logout_request_retirement();`

const samlLogoutRequestRetirementValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_logout_requests VALIDATE CONSTRAINT saml_logout_request_custody_check;`
