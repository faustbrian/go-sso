package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// RequiredEnforcementMigrationSource adds exact recovery bindings to the existing
// SSO enforcement table. Apply its caller-selected unused positive Version after
// ProviderEnforcementMigrationSource and before selecting EnforcementSigninPolicy.
// Existing disabled rows and policy revisions are retained; the original source
// and disabled registration bootstrap remain unchanged. This source grants no
// enforcement-update authority and does not enable a required policy itself.
// Code rollback retains data; no destructive down migration is supplied.
type RequiredEnforcementMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = RequiredEnforcementMigrationSource{}

// Load returns one forward-only migration without I/O. The prior table and exact
// original mode constraint must exist; arbitrary schema is not silently adopted.
func (s RequiredEnforcementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "sso_required_enforcement_recovery", migrations.TransactionModeDefault, requiredEnforcementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{migration}, nil
}

const requiredEnforcementSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.enforcement_policies
 ADD COLUMN recovery_user_id text COLLATE "C",
 ADD COLUMN recovery_totp_id text COLLATE "C",
 ADD COLUMN recovery_totp_version numeric(20,0),
 ADD COLUMN recovery_factor_authority_version numeric(20,0),
 DROP CONSTRAINT enforcement_policies_mode_check,
 ADD CONSTRAINT enforcement_policies_mode_recovery_check CHECK (
  (mode='disabled' AND num_nonnulls(recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version)=0)
  OR
  (mode='required' AND num_nonnulls(recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version)=4
   AND octet_length(recovery_user_id) BETWEEN 1 AND 128 AND recovery_user_id !~ '[\x01-\x20\x7f]'
   AND recovery_totp_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND recovery_totp_version BETWEEN 1 AND 18446744073709551615
   AND recovery_factor_authority_version BETWEEN 1 AND 18446744073709551615)
 );`
