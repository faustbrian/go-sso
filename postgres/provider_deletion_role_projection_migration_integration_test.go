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

// The recording boundary proves the SSO trigger's exact call, not the real
// organization policy epoch. Cross-module acceptance installs both real sources.
type providerDeletionProjectionFixture struct {
	ctx  context.Context
	conn *pgx.Conn
}

func newProviderDeletionProjectionFixture(t *testing.T) providerDeletionProjectionFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	f := providerDeletionProjectionFixture{ctx: ctx, conn: samlSubjectQueryDatabase(t, ctx)}
	f.exec(t, `CREATE SCHEMA organization;
CREATE TABLE organization.projection_calls (
 kind text NOT NULL, tenant_id text NOT NULL, organization_id text NOT NULL, provider_id text NOT NULL,
 generation numeric NOT NULL, mapping_version numeric NOT NULL, active boolean, cascade_id bytea
);
CREATE FUNCTION organization.project_provider_role_source(text,text,text,numeric,numeric,boolean)
RETURNS void LANGUAGE sql AS $$
 INSERT INTO organization.projection_calls VALUES ('ordinary',$1,$2,$3,$4,$5,$6,NULL)
$$;
CREATE FUNCTION organization.project_provider_role_source_deletion(text,text,text,numeric,numeric,bytea)
RETURNS void LANGUAGE plpgsql AS $$ BEGIN
 IF $3='reject' THEN RAISE EXCEPTION 'controlled deletion projector failure' USING ERRCODE='P0001'; END IF;
 INSERT INTO organization.projection_calls VALUES ('deletion',$1,$2,$3,$4,$5,false,$6);
END $$;`)
	for _, source := range []migrations.Source{
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321},
		ProviderEnableMigrationSource{Version: 324}, ProviderRoleSourceMigrationSource{Version: 325},
		ProviderDeletionMigrationSource{Version: 820, ValidationVersion: 821},
		ProviderDeletionRoleProjectionMigrationSource{Version: 823},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native provider history", err)
		}
		for _, step := range steps {
			if err := pgx.BeginFunc(ctx, f.conn, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, step.UpSQL())
				return err
			}); err != nil {
				t.Fatal("apply native provider history", step.Version(), err)
			}
		}
	}
	return f
}

func (f providerDeletionProjectionFixture) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := f.conn.Exec(f.ctx, statement, args...); err != nil {
		t.Fatal("execute provider projection case", err)
	}
}

func (f providerDeletionProjectionFixture) seed(t *testing.T, provider string, enabled bool) {
	t.Helper()
	f.exec(t, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
  enabled,enablement_proof,enablement_credential_generation)
 VALUES ('tenant','org',$1,sha256(convert_to($1,'UTF8')),decode('01','hex'),1,1,$2,
  CASE WHEN $2 THEN decode('02','hex') END,CASE WHEN $2 THEN 1 END)`, provider, enabled)
}

func (f providerDeletionProjectionFixture) counts(t *testing.T, provider string, ordinary, deletion int) {
	t.Helper()
	var gotOrdinary, gotDeletion int
	if err := f.conn.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE kind='ordinary'),count(*) FILTER (WHERE kind='deletion')
 FROM organization.projection_calls WHERE provider_id=$1`, provider).Scan(&gotOrdinary, &gotDeletion); err != nil || gotOrdinary != ordinary || gotDeletion != deletion {
		t.Fatalf("provider %s projected ordinary/deletion %d/%d, want %d/%d: %v", provider, gotOrdinary, gotDeletion, ordinary, deletion, err)
	}
}

const admitProviderDeletionProjection = `UPDATE sso_providers.providers
 SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL,
 metadata_version=metadata_version+1,metadata_configuration_envelope=decode('03','hex'),metadata_mapping_version=1,
 deletion_cascade_id=decode(repeat('02',16),'hex')
 WHERE tenant_id='tenant' AND organization_id='org' AND provider_id=$1`

func TestProviderDeletionRoleProjectionInvokesDeletionInsteadOfOrdinaryOnce(t *testing.T) {
	f := newProviderDeletionProjectionFixture(t)
	for _, enabled := range []bool{false, true} {
		provider := "disabled"
		if enabled {
			provider = "enabled"
		}
		f.seed(t, provider, enabled)
		f.counts(t, provider, 1, 0)
		f.exec(t, admitProviderDeletionProjection, provider)
		f.counts(t, provider, 1, 1)
		var exact bool
		if err := f.conn.QueryRow(f.ctx, `SELECT tenant_id='tenant' AND organization_id='org'
 AND generation=2 AND mapping_version=1 AND NOT active AND cascade_id=decode(repeat('02',16),'hex')
 FROM organization.projection_calls WHERE kind='deletion' AND provider_id=$1`, provider).Scan(&exact); err != nil || !exact {
			t.Fatal("deletion projector did not receive the exact new authority epoch and cascade", err)
		}
		f.exec(t, `UPDATE sso_providers.providers SET deletion_cascade_id=deletion_cascade_id WHERE provider_id=$1`, provider)
		f.exec(t, `UPDATE sso_providers.providers SET metadata_configuration_envelope=decode('04','hex'),
 configuration_envelope=decode('05','hex') WHERE provider_id=$1`, provider)
		f.counts(t, provider, 1, 1)
	}
}

func TestProviderDeletionRoleProjectionRejectsInvalidAdmissionAndMarkedInsert(t *testing.T) {
	f := newProviderDeletionProjectionFixture(t)
	f.seed(t, "target", false)
	for _, statement := range []string{
		`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('02',16),'hex') WHERE provider_id='target'`,
		`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('02',16),'hex'),metadata_version=3,metadata_configuration_envelope=decode('03','hex'),metadata_mapping_version=1 WHERE provider_id='target'`,
		`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('02',16),'hex'),metadata_version=2,metadata_configuration_envelope=decode('03','hex'),metadata_mapping_version=2 WHERE provider_id='target'`,
		`UPDATE sso_providers.providers SET deletion_cascade_id=decode(repeat('02',16),'hex'),metadata_version=2,metadata_configuration_envelope=decode('03','hex'),metadata_mapping_version=1,provider_id='renamed' WHERE provider_id='target'`,
		`INSERT INTO sso_providers.providers (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,deletion_cascade_id)
 VALUES ('tenant','org','inserted',sha256(convert_to('inserted','UTF8')),decode('01','hex'),1,1,decode(repeat('02',16),'hex'))`,
	} {
		_, err := f.conn.Exec(f.ctx, statement)
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != "providers_deletion_projection_admission" {
			t.Fatal("expected exact tombstone admission rejection", err)
		}
		f.counts(t, "target", 1, 0)
		f.counts(t, "inserted", 0, 0)
	}
	var unchanged bool
	if err := f.conn.QueryRow(f.ctx, `SELECT metadata_version=1 AND deletion_cascade_id IS NULL
 FROM sso_providers.providers WHERE provider_id='target'`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("rejected tombstone admission changed provider authority", err)
	}
}

func TestProviderDeletionRoleProjectionPreservesOrdinaryMixedBinaryChanges(t *testing.T) {
	f := newProviderDeletionProjectionFixture(t)
	f.seed(t, "ordinary", false)
	f.exec(t, `UPDATE sso_providers.providers SET pending_domains=2 WHERE provider_id='ordinary'`)
	f.exec(t, `UPDATE sso_providers.providers SET enabled=false WHERE provider_id='ordinary'`)
	f.counts(t, "ordinary", 1, 0)
	f.exec(t, `UPDATE sso_providers.providers SET metadata_version=2,metadata_mapping_version=1,
 metadata_configuration_envelope=decode('03','hex') WHERE provider_id='ordinary'`)
	f.counts(t, "ordinary", 2, 0)
	f.exec(t, `UPDATE sso_providers.providers SET enabled=true,enablement_proof=decode('02','hex'),
 enablement_credential_generation=1 WHERE provider_id='ordinary'`)
	f.counts(t, "ordinary", 3, 0)
	f.exec(t, `DELETE FROM sso_providers.providers WHERE provider_id='ordinary'`)
	f.counts(t, "ordinary", 4, 0)
}

func TestProviderDeletionRoleProjectionRollsBackWithProvider(t *testing.T) {
	f := newProviderDeletionProjectionFixture(t)
	f.seed(t, "rollback", false)
	err := pgx.BeginFunc(f.ctx, f.conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, admitProviderDeletionProjection, "rollback"); err != nil {
			return err
		}
		return errors.New("controlled outer transaction rollback")
	})
	if err == nil {
		t.Fatal("controlled transaction unexpectedly committed")
	}
	f.counts(t, "rollback", 1, 0)
	f.seed(t, "reject", false)
	_, err = f.conn.Exec(f.ctx, admitProviderDeletionProjection, "reject")
	var rejection *pgconn.PgError
	if !errors.As(err, &rejection) || rejection.Code != "P0001" {
		t.Fatal("controlled organization deletion failure was not propagated", err)
	}
	f.counts(t, "reject", 1, 0)
	var retained int
	if err := f.conn.QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.providers
 WHERE provider_id IN ('rollback','reject') AND metadata_version=1 AND deletion_cascade_id IS NULL`).Scan(&retained); err != nil || retained != 2 {
		t.Fatal("rollback or projector failure retained an admitted tombstone", err)
	}
}
