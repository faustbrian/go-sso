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

func TestProviderDeletionSettlementMigrationRetainsAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn := samlSubjectQueryDatabase(t, ctx)
	install := func(sql string) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql)
			return err
		}); err != nil {
			t.Fatal("install native cascade schema", err)
		}
	}
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderDeletionAdmissionMigrationSource{Version: 822},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 1 {
			t.Fatal("load cascade admission schema", err)
		}
		install(steps[0].UpSQL())
	}
	if _, err := conn.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 VALUES('tenant','org','provider',sha256(decode('01','hex')),decode('01','hex'),1,1);
 INSERT INTO sso_providers.command_effects(command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 VALUES('open','tenant','org','provider',decode('01','hex'),sha256(decode('01','hex')),1),
       ('held','tenant','org','provider',decode('02','hex'),sha256(decode('02','hex')),1)`); err != nil {
		t.Fatal("seed original native owner effects", err)
	}
	const admit = `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
  trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 VALUES(decode(repeat($1,16),'hex'),1,$2,'identity-lifecycle-consumers-v1',4,8,
  repeat($3,64),1,'2026-01-01 04:00:00+00','2026-01-01 05:00:00+00',$4,3,'pending')`
	if _, err := conn.Exec(ctx, admit, "01", "open", "a", false); err != nil {
		t.Fatal("seed pre-expansion pending admission", err)
	}
	steps, err := (ProviderDeletionSettlementMigrationSource{Version: 902, ValidationVersion: 903}).Load(ctx)
	if err != nil || len(steps) != 2 || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("load forward-only expand and validate phases", err)
	}
	install(steps[0].UpSQL())
	if _, err := conn.Exec(ctx, admit, "02", "held", "b", true); err != nil {
		t.Fatal("expanded schema blocked an older admission writer", err)
	}
	const transition = `UPDATE sso_providers.provider_deletion_cascades SET state='deleted',
 terminal_command_id=decode(repeat('03',16),'hex'),terminal_event_id=repeat('c',64),
 terminal_version=$2::numeric,terminal_at=$3::timestamptz WHERE command_id=$1`
	reject := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatal("invalid terminal receipt or retained history mutation was not denied", err)
		}
	}
	at := time.Date(2026, 1, 1, 4, 30, 0, 0, time.UTC)
	reject(transition, "open", "5", at)
	install(steps[1].UpSQL())
	reject(`UPDATE sso_providers.provider_deletion_cascades SET state='deleted' WHERE command_id='open'`)
	reject(transition, "held", "5", at)
	reject(transition, "open", "6", at)
	reject(transition, "open", "5", at.Add(30*time.Minute))
	reject(`UPDATE sso_providers.provider_deletion_cascades SET aggregate_version=5 WHERE command_id='open'`)
	reject(`DELETE FROM sso_providers.provider_deletion_cascades WHERE command_id='open'`)
	// This checks only the table's retained shape. The API integration test
	// obtains and verifies all nine actual proofs before granting settlement.
	if changed, err := conn.Exec(ctx, transition, "open", "5", at); err != nil || changed.RowsAffected() != 1 {
		t.Fatal("validated schema did not retain the exact terminal receipt", err)
	}
	reject(`UPDATE sso_providers.provider_deletion_cascades SET terminal_event_id=repeat('d',64) WHERE command_id='open'`)
	reject(`DELETE FROM sso_providers.provider_deletion_cascades WHERE command_id='open'`)
	var conserved bool
	if err := conn.QueryRow(ctx, `SELECT state='deleted' AND aggregate_version=4 AND terminal_version=5
 AND trigger_event_id=repeat('a',64) AND terminal_event_id=repeat('c',64)
 AND terminal_at=$1 AND NOT legal_hold AND legal_hold_version=3
 FROM sso_providers.provider_deletion_cascades WHERE command_id='open'`, at).Scan(&conserved); err != nil || !conserved {
		t.Fatal("terminalization changed original admission or retained hold evidence", err)
	}
}
