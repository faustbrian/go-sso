//go:build integration

package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// StoredNotCommittedErrorForTest runs the replayed not-committed receipt
// mapping for one callback or confirmation command, as the services do when
// the Kernel returns a stored not-committed receipt without an error.
func StoredNotCommittedErrorForTest(ctx context.Context, r *ProviderRouter, tenant identity.TenantID, command identity.CommandID, confirmation bool) error {
	return r.storedNotCommittedError(ctx, tenant, command, confirmation)
}
