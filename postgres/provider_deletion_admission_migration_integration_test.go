//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestProviderDeletionAdmissionStorageRequiresOriginalEffectAndGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn := samlSubjectQueryDatabase(t, ctx)
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderDeletionAdmissionMigrationSource{Version: 822},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 1 || steps[0].DownSQL() != "" {
			t.Fatal("load forward-only native receipt schema", err)
		}
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, steps[0].UpSQL())
			return err
		}); err != nil {
			t.Fatal("install isolated native receipt schema", err)
		}
	}
	if _, err := conn.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 VALUES('tenant','org','provider',sha256(decode('01','hex')),decode('01','hex'),1,1);
 INSERT INTO sso_providers.command_effects(command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 VALUES('original','tenant','org','provider',decode('01','hex'),sha256(decode('01','hex')),1)`); err != nil {
		t.Fatal("seed exact parent feature effect", err)
	}

	const admit = `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
  trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 VALUES(decode(repeat('02',16),'hex'),1,$1,'identity-lifecycle-consumers-v1',4,8,
  repeat('a',64),1,'2026-11-29 04:00:00+00','2026-11-29 05:00:00+00',true,3,'pending')`
	assertRejected := func(code string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatal("wrong native cascade invariant result", code, err)
		}
	}
	_, err := conn.Exec(ctx, admit, "absent")
	assertRejected("23503", err)
	if _, err := conn.Exec(ctx, admit, "original"); err != nil {
		t.Fatal("record pending cascade at exact original effect", err)
	}
	_, err = conn.Exec(ctx, admit, "original")
	assertRejected("23505", err)

	const member = `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 VALUES(decode(repeat('02',16),'hex'),$1::numeric,$2,1,sha256(decode('01','hex')),$3)`
	_, err = conn.Exec(ctx, member, 2, "sso", "pending")
	assertRejected("23503", err)
	_, err = conn.Exec(ctx, member, 1, "sso", "closed")
	assertRejected("23514", err)
	_, err = conn.Exec(ctx, member, 1, "foreign-consumer", "pending")
	assertRejected("23514", err)
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		if _, err := conn.Exec(ctx, member, 1, consumer, "pending"); err != nil {
			t.Fatal("record required generation-bound consumer", consumer, err)
		}
	}
	var count int
	var held bool
	var holdVersion, state string
	if err := conn.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE cascade_id=c.cascade_id AND generation=c.generation),
 legal_hold,legal_hold_version::text,state
 FROM sso_providers.provider_deletion_cascades c WHERE command_id='original'`).Scan(&count, &held, &holdVersion, &state); err != nil || count != 9 || !held || holdVersion != "3" || state != "pending" {
		t.Fatal("frozen closure set or hold was not retained", count, held, holdVersion, state, err)
	}
	_, err = conn.Exec(ctx, `UPDATE sso_providers.provider_deletion_cascades SET state='deleted' WHERE command_id='original'`)
	assertRejected("23514", err)
}
