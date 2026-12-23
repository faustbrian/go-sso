package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// EnforcementPolicyDomainsMigrationSource records the verified domains of each
// required enforcement revision. Apply its caller-selected unused positive
// Version after RequiredEnforcementMigrationSource and before running code that
// activates or deactivates enforcement: activation writes its domain in the same
// transaction and fails closed without this table.
//
// There is no backfill. The command journal stores activation intent only as
// keyed digests, so a required revision activated before this migration has no
// recoverable domain; its ordinary deactivation fails closed with a conflict.
// The emergency break-glass disable never reads domains and stays available.
// Operator recovery for such a policy: disable it with the emergency
// break-glass disable, then activate it again, which records its domain; from
// then on ordinary disable works.
// The table is new, so creating it blocks no traffic beyond the brief lock its
// foreign key takes on the policy table. That lock is bounded by a five-second
// lock_timeout; the migration runner must retry the migration when it fails on
// that timeout behind a long transaction. The foreign key is NO ACTION, so any
// future organization-deletion cascade must delete an organization's domain
// rows before its policy row. Code rollback retains the rows; no destructive
// down migration is supplied.
type EnforcementPolicyDomainsMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = EnforcementPolicyDomainsMigrationSource{}

// Load returns one forward-only migration without I/O.
func (s EnforcementPolicyDomainsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "sso_enforcement_policy_domains", migrations.TransactionModeDefault, enforcementPolicyDomainsSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{migration}, nil
}

// The domain grammar is the canonical lowercase ASCII DNS form that
// organization.CanonicalDomain produces; Go validates it before any write.
const enforcementPolicyDomainsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE sso_providers.enforcement_policy_domains (
 tenant_id text COLLATE "C" NOT NULL,
 organization_id text COLLATE "C" NOT NULL,
 policy_version numeric(20,0) NOT NULL CHECK(policy_version BETWEEN 1 AND 18446744073709551615),
 domain text COLLATE "C" NOT NULL CHECK(octet_length(domain) BETWEEN 1 AND 253 AND domain ~ '^[a-z0-9.-]+$'),
 PRIMARY KEY(tenant_id,organization_id,policy_version,domain),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES sso_providers.enforcement_policies(tenant_id,organization_id)
);`

const insertEnforcementPolicyDomainSQL = `INSERT INTO sso_providers.enforcement_policy_domains(tenant_id,organization_id,policy_version,domain)
 VALUES($1,$2,$3::numeric,$4)`

// Read after the caller's policy CAS, which holds the policy row lock, so the
// set cannot change between the check and the commit.
const readEnforcementPolicyDomainsSQL = `SELECT domain FROM sso_providers.enforcement_policy_domains
 WHERE tenant_id=$1 AND organization_id=$2 AND policy_version=$3::numeric ORDER BY domain LIMIT 129`
