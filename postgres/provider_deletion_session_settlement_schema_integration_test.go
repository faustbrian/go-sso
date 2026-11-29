//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNativeProviderDeletionSessionSettlementSourceRetention(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f := x.start.start.enable.f
	tenant, start := x.start.start.config.TenantID, x.started.TransactionID
	installNativeProviderDeletionHistory(t, f, false)
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 865})
	for _, query := range []string{
		`UPDATE sso_providers.login_transactions SET start_command_id=callback_command_id
 WHERE tenant_id=$1 AND start_command_id=$2`,
		`DELETE FROM sso_providers.login_transactions WHERE tenant_id=$1 AND start_command_id=$2`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, query, tenant, start)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != "login_transactions_deletion_session_source_guard" {
			t.Fatal("an original source cannot move or disappear after selecting settlement retention", err)
		}
	}
	issued, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("the additive retention guard must preserve the existing native SP completion writer", err)
	}
	var retained, empty bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(
 SELECT 1 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND start_command_id=$2 AND completed_at IS NOT NULL),
 NOT EXISTS (SELECT 1 FROM sso_providers.provider_deletion_session_progress)
 AND NOT EXISTS (SELECT 1 FROM sso_providers.provider_deletion_session_revocation_links)`, tenant, start).Scan(&retained, &empty); err != nil || !retained || !empty {
		t.Fatal("the migration and old writer must preserve original sources without synthesizing settlement or linkage", err)
	}
}
