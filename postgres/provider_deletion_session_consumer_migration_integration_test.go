//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNativeProviderDeletionSessionConsumerMigrationRejectsChangedPredecessor(t *testing.T) {
	x, _ := newNativeProviderDeletionFixture(t)
	f := x.f
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE sso_providers.provider_deletion_consumers
 DROP CONSTRAINT provider_deletion_consumers_state_check,
 ADD CONSTRAINT provider_deletion_consumers_state_check CHECK(state IN ('pending','other-local-state'))`); err != nil {
		t.Fatal("establish a different predecessor in the disposable native schema", err)
	}
	steps, err := (ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 872, ValidationVersion: 873}).Load(f.ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load the real owner migration", err)
	}
	var violation *pgconn.PgError
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); !errors.As(err, &violation) || violation.Code != "23514" ||
		violation.ConstraintName != "provider_deletion_consumers_state_check" {
		t.Fatal("did not reject the unexpected installed pending predicate", err)
	}
	var preserved bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_deletion_consumers'::regclass
  AND conname='provider_deletion_consumers_state_check'
  AND position('other-local-state' IN pg_catalog.pg_get_constraintdef(oid,false))>0)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='sso_providers.provider_deletion_consumers'::regclass AND NOT attisdropped
  AND attname IN ('applied_command_id','session_ack_command_id','session_ack_digest','applied_at'))`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("partial expansion survived a rejected predecessor", err)
	}
}
