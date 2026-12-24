package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// Token erasure reasons recorded on a crypto-erased enterprise token set.
const (
	providerTokenErasureUnlinked       = "unlinked"
	providerTokenErasureUserAnonymized = "user-anonymized"
	providerTokenErasureProviderDelete = "provider-deleted"
)

// providerTokenErasureScope selects the retained token sets one lifecycle
// event erases: every set of a user, of one linked account, or of one
// provider. Exactly one scope applies.
type providerTokenErasureScope struct {
	tenant       identity.TenantID
	user         identity.UserID
	account      string
	organization string
	provider     string
}

const eraseProviderTokenSetsSQL = `UPDATE sso_providers.provider_login_token_sets
 SET local_disposition='erased',erasure_ciphertext_digest=sha256(token_ciphertext),token_ciphertext=NULL,
 erasure_reason=$2,erasure_source=$3,erasure_at=clock_timestamp()
 WHERE tenant_id=$1 AND local_disposition='retained' AND `

// eraseProviderTokenSets crypto-erases every retained token set in scope, in
// the caller's transaction, keeping each row and its linkage. Erased and
// erased-local rows are left alone, so a repeated erasure changes nothing
// and returns zero. It never calls a provider or reports remote revocation.
func eraseProviderTokenSets(ctx context.Context, exec samlReplayExec, reason string, source []byte, scope providerTokenErasureScope) (int64, error) {
	if ctx == nil || exec == nil || len(source) != 16 || scope.tenant == "" {
		return 0, sso.ErrInvalidInput
	}
	switch reason {
	case providerTokenErasureUnlinked, providerTokenErasureUserAnonymized, providerTokenErasureProviderDelete:
	default:
		return 0, sso.ErrInvalidInput
	}
	statement, args := eraseProviderTokenSetsSQL, []any{string(scope.tenant), reason, source}
	switch {
	case scope.user != "" && scope.account == "" && scope.organization == "" && scope.provider == "":
		statement += `user_id=$4`
		args = append(args, string(scope.user))
	case scope.user != "" && scope.account != "" && scope.organization == "" && scope.provider == "":
		statement += `user_id=$4 AND account_id=$5`
		args = append(args, string(scope.user), scope.account)
	case scope.user == "" && scope.account == "" && scope.organization != "" && scope.provider != "":
		statement += `organization_id=$4 AND provider_id=$5`
		args = append(args, scope.organization, scope.provider)
	default:
		return 0, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return exec(ctx, statement, args...)
}
