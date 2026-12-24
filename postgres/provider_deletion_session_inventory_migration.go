package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionInventoryMigrationSource adds provider-scoped,
// immutable-key access paths for deletion session candidate pages. Each selected
// stream has its own nontransactional concurrent index build. Zero omits that
// stream; select at least one. If both are selected, SAMLIDPVersion must be
// greater than SPVersion. The caller owns unused versions up to math.MaxInt64.
//
// Apply SPVersion after LoginTransactionMigrationSource. The optional IdP index
// can be applied independently after SAMLIDPConfirmationMigrationSource creates
// its table. Apply the selected schema through the caller's migration runner
// before enabling the corresponding candidate reader; this library does not
// deploy or apply migrations. Neither index filters terminal or pending rows.
//
// The caller must set a short connection-level lock_timeout (for example 5s)
// on the runner's migration connection before applying this source, and restore
// the previous setting on that same connection afterwards, including on failure.
// Do not impose a short statement_timeout on a concurrent build. UpSQL contains
// exactly one statement because the no-transaction adapter sends it in one
// ExecContext call; concatenating SET or RESET would create a transaction block.
//
// Before enabling reads, verify pg_index.indisvalid and the expected index
// definition. A failed or cancelled build may leave an invalid index: inspect
// its state and explicitly DROP INDEX CONCURRENTLY before rebuilding under the
// caller's recovery procedure. There is no IF NOT EXISTS shortcut or destructive
// down migration. Reverting application code leaves both additive indexes in
// place; there is no row backfill or change to issuance or deletion authority.
type ProviderDeletionSessionInventoryMigrationSource struct {
	SPVersion      migrations.Version
	SAMLIDPVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionSessionInventoryMigrationSource{}

// Load returns one forward-only history entry per selected stream, without I/O
// or side effects. Nil context or invalid versions return sso.ErrInvalidInput;
// an already-cancelled context returns its error without a migration history.
func (s ProviderDeletionSessionInventoryMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || (s.SPVersion == 0 && s.SAMLIDPVersion == 0) {
		return nil, sso.ErrInvalidInput
	}
	if s.SPVersion > migrations.Version(math.MaxInt64) || s.SAMLIDPVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if s.SPVersion != 0 && s.SAMLIDPVersion != 0 && s.SAMLIDPVersion <= s.SPVersion {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	history := make([]migrations.Migration, 0, 2)
	for _, stream := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.SPVersion, "sso_login_transactions_deletion_inventory", providerDeletionSessionSPInventorySQL},
		{s.SAMLIDPVersion, "sso_saml_idp_confirmations_deletion_inventory", providerDeletionSessionSAMLIDPInventorySQL},
	} {
		if stream.version == 0 {
			continue
		}
		step, err := migrations.NewMigration(stream.version, stream.name, migrations.TransactionModeNone, stream.sql, "")
		if err != nil {
			return nil, sso.ErrUnavailable
		}
		history = append(history, step)
	}
	return history, nil
}

const providerDeletionSessionSPInventorySQL = `CREATE INDEX CONCURRENTLY login_transactions_deletion_inventory_idx
 ON sso_providers.login_transactions (provider_id, tenant_id, organization_id, start_command_id);`

const providerDeletionSessionSAMLIDPInventorySQL = `CREATE INDEX CONCURRENTLY saml_idp_confirmations_deletion_inventory_idx
 ON sso_providers.saml_idp_confirmations (provider_id, tenant_id, organization_id, confirmation_id);`

// SAMLLogoutRequestDeletionInventoryMigrationSource adds the provider-scoped
// keyset index that ListProviderDeletionSAMLLogoutRequests pages. Apply it
// after SAMLLogoutRequestMigrationSource. It is one nontransactional
// concurrent build with the same lock_timeout, invalid-index recovery and
// rollback rules as ProviderDeletionSessionInventoryMigrationSource; the
// caller owns Version.
type SAMLLogoutRequestDeletionInventoryMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = SAMLLogoutRequestDeletionInventoryMigrationSource{}

// Load returns the single forward-only history entry, without I/O.
func (s SAMLLogoutRequestDeletionInventoryMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "sso_saml_logout_requests_deletion_inventory", migrations.TransactionModeNone, samlLogoutRequestDeletionInventorySQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

const samlLogoutRequestDeletionInventorySQL = `CREATE INDEX CONCURRENTLY saml_logout_requests_deletion_inventory_idx
 ON sso_providers.saml_logout_requests (provider_id, tenant_id, organization_id, start_command_id);`
