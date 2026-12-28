//go:build integration

package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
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

// RefuseSendForTest makes this instance's claimed revocations fail before
// they are sent, as a transport that refuses before sending would. It counts
// each attempt in sent.
func (s *SSOOrganizationDeletionRevocation) RefuseSendForTest(sent *int) {
	s.send = func(ctx context.Context, revoker *oauth.OAuth2RefreshRevocationProvider, custody oauth.RefreshToken) error {
		*sent++
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		return revoker.Revoke(cancelled, custody)
	}
}

// SettleProviderGrantRevocationSQLForTest exposes the settlement statement so
// a row can prove its fence binding on attempt purpose and attempt.
const SettleProviderGrantRevocationSQLForTest = settleProviderGrantRevocationSQL

// KeptSQLForTest returns the kept-for-revocation predicate for a token set
// table: the join, or the skip used when no provider is opted into
// revocation.
func KeptSQLForTest(table, providers string, skip bool) string {
	if skip {
		return (&SSOOrganizationDeletion{}).keptSQL(table, providers)
	}
	return ssoOrganizationDeletionKeptSQL(table, providers)
}
