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

func TestProviderDeletionMigrationKeepsRetiredProviderDisabled(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	conn := samlSubjectQueryDatabase(t, ctx)
	apply := func(step migrations.Migration) {
		t.Helper()
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, step.UpSQL())
			return err
		})
		if err != nil {
			t.Fatal("apply exact source-owned migration", step.Version(), err)
		}
	}
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321}, ProviderEnableMigrationSource{Version: 324},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 1 {
			t.Fatal("load predecessor provider schema", err)
		}
		apply(steps[0])
	}
	if _, err := conn.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
  enabled,enablement_proof,enablement_credential_generation)
 SELECT 'tenant','org',p,sha256(convert_to(p,'UTF8')),decode('01','hex'),1,1,enabled,
  CASE WHEN enabled THEN decode('02','hex') END, CASE WHEN enabled THEN 1 END
 FROM (VALUES ('target',true),('neighbor',false)) AS fixture(p,enabled)`); err != nil {
		t.Fatal("establish populated pre-expansion provider table", err)
	}
	heap := func() string {
		t.Helper()
		var file string
		if err := conn.QueryRow(ctx, `SELECT pg_relation_filenode('sso_providers.providers'::regclass)::text`).Scan(&file); err != nil {
			t.Fatal("observe provider table storage", err)
		}
		return file
	}
	before := heap()
	steps, err := (ProviderDeletionMigrationSource{Version: 820, ValidationVersion: 821}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load provider deletion expansion and validation", err)
	}
	apply(steps[0])

	const validationSQL = `SELECT convalidated FROM pg_constraint
 WHERE conrelid='sso_providers.providers'::regclass AND conname='providers_deletion_denial_check'`
	var validated bool
	if err := conn.QueryRow(ctx, validationSQL).Scan(&validated); err != nil || validated {
		t.Fatal("expansion must not validate the populated table", err)
	}
	var enabled bool
	var retired []byte
	if err := conn.QueryRow(ctx, `SELECT enabled,deletion_cascade_id FROM sso_providers.providers WHERE provider_id='target'`).Scan(&enabled, &retired); err != nil || !enabled || retired != nil || before != heap() {
		t.Fatal("expansion changed original active provider or rewrote its heap", err)
	}
	deny := func(statement, constraint string) {
		t.Helper()
		_, err := conn.Exec(ctx, statement)
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != constraint {
			t.Fatal("expected exact provider deletion invariant", constraint, err)
		}
	}
	deny(`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('02',16),'hex') WHERE provider_id='target'`, "providers_deletion_denial_check")
	deny(`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('00',16),'hex') WHERE provider_id='neighbor'`, "providers_deletion_denial_check")
	if tag, err := conn.Exec(ctx, `UPDATE sso_providers.providers
 SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL,deletion_cascade_id=decode(repeat('02',16),'hex')
 WHERE tenant_id='tenant' AND organization_id='org' AND provider_id='target'`); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("could not store one disabled tombstone", err)
	}

	enable := func(provider string) error {
		_, err := conn.Exec(ctx, enableProviderSQL, "tenant", "org", provider, "2", []byte{1}, "1", []byte{2}, "1", "1")
		return err
	}
	var violation *pgconn.PgError
	if err := enable("target"); !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != "providers_deletion_denial_check" {
		t.Fatal("previous enable writer did not reject the retired provider", err)
	}
	if err := enable("neighbor"); err != nil {
		t.Fatal("previous enable writer no longer supports the unaffected provider", err)
	}
	deny(`UPDATE sso_providers.providers SET deletion_cascade_id=NULL WHERE provider_id='target'`, "providers_deletion_tombstone_guard")
	deny(`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('03',16),'hex') WHERE provider_id='target'`, "providers_deletion_tombstone_guard")
	deny(`UPDATE sso_providers.providers SET provider_id='renamed' WHERE provider_id='target'`, "providers_deletion_tombstone_guard")
	deny(`DELETE FROM sso_providers.providers WHERE provider_id='target'`, "providers_deletion_tombstone_guard")
	deny(`UPDATE sso_providers.providers SET metadata_version=2,metadata_mapping_version=1,
 metadata_configuration_envelope=decode('05','hex') WHERE provider_id='target' AND NOT enabled`, "providers_deletion_tombstone_guard")

	apply(steps[1])
	if err := conn.QueryRow(ctx, validationSQL).Scan(&validated); err != nil || !validated || before != heap() {
		t.Fatal("later validation did not validate in place", err)
	}
	if err := conn.QueryRow(ctx, `SELECT enabled,deletion_cascade_id FROM sso_providers.providers WHERE provider_id='target'`).Scan(&enabled, &retired); err != nil || enabled || len(retired) != 16 || retired[0] != 2 {
		t.Fatal("retired provider state was not preserved", err)
	}
}
