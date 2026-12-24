//go:build integration

package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// EraseProviderTokenSetsForTest runs the token erasure primitive in its own
// committed transaction, as an erasing owner does inside its Work.
func EraseProviderTokenSetsForTest(ctx context.Context, pool *database.Pool, reason string, source []byte, tenant identity.TenantID, user identity.UserID, account, organization, provider string) (int64, error) {
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	n, err := eraseProviderTokenSets(ctx, func(ctx context.Context, sql string, args ...any) (int64, error) {
		tag, err := tx.Exec(ctx, sql, args...)
		return tag.RowsAffected(), err
	}, reason, source, providerTokenErasureScope{tenant: tenant, user: user, account: account, organization: organization, provider: provider})
	if err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}
