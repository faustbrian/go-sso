package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// SAMLLogoutSubjectRetirementBasisMigrationSource records why a SAML logout
// subject was retired: the user's own local logout, a durable revocation of
// its session by any means, or its session's absolute expiry. Only the
// local-logout basis carries a local logout command. Apply both steps after
// SAMLLogoutSubjectRetirementMigrationSource. The expansion adds a nullable
// column and the new custody check NOT VALID; existing retired rows read as
// the local-logout basis. The second step validates the new check and then
// drops the old one, which until then still requires a local logout command.
// Both steps take a 5s lock_timeout and rewrite no rows; keep them on code
// rollback, since retired custody cannot be reconstructed.
type SAMLLogoutSubjectRetirementBasisMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SAMLLogoutSubjectRetirementBasisMigrationSource{}

// Load returns the expansion and the separate validation. The caller selects
// two unused, strictly ordered versions.
func (s SAMLLogoutSubjectRetirementBasisMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_saml_logout_subject_retirement_basis", migrations.TransactionModeDefault, samlLogoutSubjectRetirementBasisSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_saml_logout_subject_retirement_basis_validate", migrations.TransactionModeDefault, samlLogoutSubjectRetirementBasisValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const samlLogoutSubjectRetirementBasisSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_logout_subjects
 ADD COLUMN retirement_basis text COLLATE "C",
 ADD CONSTRAINT saml_logout_subject_basis_check CHECK (
   (retired_at IS NULL AND retirement_basis IS NULL AND retirement_command_id IS NULL AND retirement_cascade_id IS NULL
    AND local_logout_command_id IS NULL
    AND match_key_version IS NOT NULL AND subject_digest IS NOT NULL AND subject_envelope IS NOT NULL)
   OR (retired_at IS NOT NULL AND isfinite(retired_at) AND retired_at>=issued_at
    AND retirement_command_id IS NOT NULL AND octet_length(retirement_command_id)=16
    AND retirement_cascade_id IS NOT NULL AND octet_length(retirement_cascade_id)=16
    AND retirement_command_id<>issuance_command_id
    AND match_key_version IS NULL AND subject_digest IS NULL AND session_index_digest IS NULL AND subject_envelope IS NULL
    AND ((coalesce(retirement_basis,'local-logout')='local-logout'
      AND local_logout_command_id IS NOT NULL AND octet_length(local_logout_command_id)=16
      AND local_logout_command_id<>issuance_command_id AND retirement_command_id<>local_logout_command_id)
     OR (retirement_basis IN ('revoked','expired') AND local_logout_command_id IS NULL)))
 ) NOT VALID;`

const samlLogoutSubjectRetirementBasisValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.saml_logout_subjects VALIDATE CONSTRAINT saml_logout_subject_basis_check;
ALTER TABLE sso_providers.saml_logout_subjects DROP CONSTRAINT saml_logout_subject_custody_check;`
