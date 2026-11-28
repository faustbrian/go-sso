package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderEnforcementMigrationSource opts into organization-scoped disabled SSO
// enforcement policies. Apply after ProviderMigrationSource and before enabling
// enforcement-aware registration. Version is a caller-selected unused positive
// version in the native migration history shared with the other sources.
//
// Installation creates an empty SSO-owned table without backfilling providers or
// changing another owner's schema. The source owns neither a runner nor a
// transaction lifetime. Code rollback retains policies; no destructive down SQL
// is provided.
type ProviderEnforcementMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = ProviderEnforcementMigrationSource{}

// Load returns additive forward-only history without I/O. Invalid versions, a
// nil context or cancellation return no partial history. An existing policy
// table is an installation error rather than data to adopt silently.
func (s ProviderEnforcementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "sso_provider_enforcement_policies", migrations.TransactionModeDefault, providerEnforcementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{migration}, nil
}

// Enforcement remains disabled until the lockout and recovery gates in the
// enterprise SSO implementation plan are implemented; table installation alone
// must not make another mode representable.
const providerEnforcementSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE sso_providers.enforcement_policies (
 tenant_id text COLLATE "C" NOT NULL CHECK(octet_length(tenant_id) BETWEEN 1 AND 128),
 organization_id text COLLATE "C" NOT NULL CHECK(octet_length(organization_id) BETWEEN 1 AND 128),
 version numeric(20,0) NOT NULL CHECK(version BETWEEN 1 AND 18446744073709551615),
 mode text COLLATE "C" NOT NULL CHECK(mode='disabled'),
 PRIMARY KEY(tenant_id,organization_id)
);`
