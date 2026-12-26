package postgres

import (
	"context"
	"math"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderOIDCLocalDispositionStandaloneMigrationSource expands the native
// vault row with the same local tombstone as
// ProviderOIDCLocalDispositionMigrationSource, but without the foreign key to
// provider_deletion_cascades, so a host that erases tokens for user
// anonymization needs no provider-deletion schema. Install exactly one of the
// two variants. A host that later installs provider deletion adds the cascade
// key with ProviderOIDCLocalDispositionCascadeMigrationSource.
// ProviderTokenErasureMigrationSource accepts either variant. Rollback retains
// this forward history; no destructive down SQL is provided.
type ProviderOIDCLocalDispositionStandaloneMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderOIDCLocalDispositionStandaloneMigrationSource{}

// Load returns the expansion and validation without I/O. Versions must be
// unused positive identities in increasing signed-64-bit order.
func (s ProviderOIDCLocalDispositionStandaloneMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_oidc_local_token_disposition_standalone", migrations.TransactionModeDefault,
		providerOIDCLocalDispositionStandaloneSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_oidc_local_token_disposition_standalone_validate", migrations.TransactionModeDefault,
		providerOIDCLocalDispositionStandaloneValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

// providerOIDCLocalDispositionCascadeKeySQL is the cascade foreign key clause
// of the landed expansion, which the standalone variant leaves out.
const providerOIDCLocalDispositionCascadeKeySQL = `
 ADD CONSTRAINT provider_login_token_sets_local_disposition_cascade_fk
  FOREIGN KEY(local_disposition_cascade_id,local_disposition_generation)
  REFERENCES sso_providers.provider_deletion_cascades(cascade_id,generation) NOT VALID,`

// The standalone expansion is the landed expansion minus its cascade key, so
// both variants keep one definition of the tombstone and its trigger.
var providerOIDCLocalDispositionStandaloneSQL = strings.Replace(providerOIDCLocalDispositionSQL, providerOIDCLocalDispositionCascadeKeySQL, "", 1)

const providerOIDCLocalDispositionStandaloneValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_login_token_sets
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_check,
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_command_fk;`

// ProviderOIDCLocalDispositionCascadeMigrationSource adds the tombstone's
// foreign key to provider_deletion_cascades on a host that installed the
// standalone variant and now installs provider deletion. Apply it after the
// deletion admission history. Where the key already exists (the landed
// variant) both steps change nothing. The expansion adds the key NOT VALID
// under a 5s lock_timeout; the validation step validates it and must commit
// separately. Rollback retains this forward history.
type ProviderOIDCLocalDispositionCascadeMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderOIDCLocalDispositionCascadeMigrationSource{}

// Load returns the expansion and validation without I/O.
func (s ProviderOIDCLocalDispositionCascadeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "sso_oidc_local_token_disposition_cascade", migrations.TransactionModeDefault,
		providerOIDCLocalDispositionCascadeSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "sso_oidc_local_token_disposition_cascade_validate", migrations.TransactionModeDefault,
		providerOIDCLocalDispositionCascadeValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const providerOIDCLocalDispositionCascadeSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF to_regprocedure('sso_providers.keep_oidc_local_token_disposition()') IS NULL THEN
  RAISE EXCEPTION 'install a local token disposition migration before its cascade key';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_login_token_sets'::regclass
   AND conname='provider_login_token_sets_local_disposition_cascade_fk') THEN
  ALTER TABLE sso_providers.provider_login_token_sets
   ADD CONSTRAINT provider_login_token_sets_local_disposition_cascade_fk
   FOREIGN KEY(local_disposition_cascade_id,local_disposition_generation)
   REFERENCES sso_providers.provider_deletion_cascades(cascade_id,generation) NOT VALID;
 END IF;
END $$;`

const providerOIDCLocalDispositionCascadeValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_login_token_sets
 VALIDATE CONSTRAINT provider_login_token_sets_local_disposition_cascade_fk;`
