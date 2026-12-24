package postgres

import (
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// A stored not-committed receipt carries no terminal class. Only the owner's
// refusal cleanup completes the login transaction or pending confirmation
// under a command that did not commit, so that completion is what marks the
// replayed receipt as a terminal denial. Any other not-committed receipt,
// such as a dependency failure or deadline, left the custody pending.
const providerLoginRefusedByCommandSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.login_transactions
 WHERE tenant_id=$1 AND callback_command_id=$2 AND completed_at IS NOT NULL)`

const samlIDPConfirmationRefusedByCommandSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.saml_idp_confirmations
 WHERE tenant_id=$1 AND completion_command_id=$2 AND completed_at IS NOT NULL)`

// storedNotCommittedError maps a replayed not-committed callback receipt to
// sso.ErrForbidden when its refusal erased the login custody, and to
// sso.ErrUnavailable otherwise.
func (r *ProviderRouter) storedNotCommittedError(ctx context.Context, tenant identity.TenantID, command identity.CommandID, confirmation bool) error {
	if r == nil || r.pool == nil || ctx == nil {
		return sso.ErrUnavailable
	}
	statement, argument := providerLoginRefusedByCommandSQL, any(string(command))
	if confirmation {
		id, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
		if err != nil || len(id) != 16 {
			return sso.ErrUnavailable
		}
		statement, argument = samlIDPConfirmationRefusedByCommandSQL, id
	}
	var refused bool
	if err := r.pool.Raw().QueryRow(ctx, statement, string(tenant), argument).Scan(&refused); err != nil {
		return providerError(ctx, err)
	}
	if refused {
		return sso.ErrForbidden
	}
	return sso.ErrUnavailable
}

// notCommittedReplay reports a valid not-committed receipt for exactly the
// entered command.
func notCommittedReplay(result identity.CommandResult, entered identity.CommandID) bool {
	return result.Validate() == nil && result.Binding.CommandID == entered && result.Outcome == identity.CommitOutcomeNotCommitted
}
