//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// The positive fixture is the actual enabled callback's native deposit. These
// refusals never fabricate a disposition command, tombstone or erasure proof.
func TestNativeOIDCLocalDispositionSchemaPreservesRetainedCustodyWithoutProof(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted || x.posts.Load() != 1 {
		t.Fatal("actual native callback did not deposit retained token custody", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	history, err := (ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001}).Load(f.ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("load the native forward-only disposition phases", err)
	}
	for _, migration := range history {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(f.ctx)
			t.Fatal("install disposition history under a separate phase transaction", err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal("commit the declared disposition phase", err)
		}
	}
	tenant, callback := string(x.start.config.TenantID), string(completed.Completion.Binding.CommandID)
	var originalDigest []byte
	var retained bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT sha256(token_ciphertext),local_disposition='retained'
 AND local_disposition_cascade_id IS NULL AND local_disposition_generation IS NULL
 AND local_disposition_command_id IS NULL AND local_disposition_at IS NULL
 AND local_disposition_ciphertext_digest IS NULL
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback).
		Scan(&originalDigest, &retained)
	defer clear(originalDigest)
	if err != nil || !retained || len(originalDigest) != 32 {
		t.Fatal("expansion changed the real existing ciphertext or fabricated a disposition", err)
	}
	for _, refusal := range []struct{ name, sql string }{
		{"erase-without-proof", `UPDATE sso_providers.provider_login_token_sets SET token_ciphertext=NULL WHERE tenant_id=$1 AND callback_command_id=$2`},
		{"delete-custody-row", `DELETE FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`},
		{"change-origin-metadata", `UPDATE sso_providers.provider_login_token_sets SET subject=subject||'-changed' WHERE tenant_id=$1 AND callback_command_id=$2`},
	} {
		t.Run(refusal.name, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, mutationErr := tx.Exec(f.ctx, refusal.sql, tenant, callback)
			rollbackErr := tx.Rollback(f.ctx)
			var classified *pgconn.PgError
			if !errors.As(mutationErr, &classified) || classified.Code != "P0001" && classified.Code != "23514" {
				t.Fatal("mutation was not refused by the selected native disposition invariant")
			}
			if rollbackErr != nil {
				t.Fatal("rollback refused mutation", rollbackErr)
			}
			var unchanged bool
			err = f.pool.Raw().QueryRow(f.ctx, `SELECT local_disposition='retained' AND sha256(token_ciphertext)=$3
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback, originalDigest).Scan(&unchanged)
			if err != nil || !unchanged || x.posts.Load() != 1 {
				t.Fatal("refused disposition changed real custody or repeated protocol exchange", err)
			}
		})
	}
}
