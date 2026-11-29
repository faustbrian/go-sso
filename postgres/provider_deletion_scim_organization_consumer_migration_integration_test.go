//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"testing"

	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// These bytes exercise only the storage shape. The native application writer,
// not this schema, must authenticate a canonical scoped acknowledgement.
const scimOrganizationSchemaApplicationSQL = `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=$3,applied_at=$4::timestamptz,
 scim_acknowledgement=$5,scim_ack_key_version=$6
 WHERE cascade_id=$1 AND generation=1 AND consumer_id=$2`

func scimOrganizationSchemaRejected(t *testing.T, err error) {
	t.Helper()
	var violation *pgconn.PgError
	if !errors.As(err, &violation) || violation.Code != "23514" {
		t.Fatal("expected the consumer CHECK or retention guard to refuse the write", err)
	}
}

func scimOrganizationSchemaCascade(t *testing.T, x nativeSCIMRetirementFixture) []byte {
	t.Helper()
	return nativeSAMLRetirementIDBytes(t, string(x.cascade.CascadeID))
}

func scimOrganizationSchemaLayout(t *testing.T, x nativeSCIMRetirementFixture) string {
	t.Helper()
	var layout string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT jsonb_build_object(
 'tables',(SELECT jsonb_agg(c.relname ORDER BY c.relname)
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='sso_providers' AND c.relkind IN ('r','p')),
 'columns',(SELECT jsonb_agg(jsonb_build_array(a.attnum,a.attname,a.atttypid,a.attnotnull) ORDER BY a.attnum)
 FROM pg_catalog.pg_attribute a
 WHERE a.attrelid='sso_providers.provider_deletion_consumers'::regclass AND a.attnum>0 AND NOT a.attisdropped)
 )::text`).Scan(&layout); err != nil {
		t.Fatal("inspect existing consumer table and proof-column layout", err)
	}
	return layout
}

func scimOrganizationSchemaCanonicalCheck(t *testing.T, x nativeSCIMRetirementFixture, phase int) {
	t.Helper()
	var canonicalValidated bool
	var shadows, validatedShadows int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_deletion_consumers'::regclass
  AND conname='provider_deletion_consumers_authorization_application_check'
  AND contype='c' AND convalidated),
 (SELECT count(*) FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_deletion_consumers'::regclass
  AND conname='provider_deletion_consumers_scim_organization_application_check'),
 (SELECT count(*) FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_deletion_consumers'::regclass
  AND conname='provider_deletion_consumers_scim_organization_application_check' AND convalidated)`).Scan(&canonicalValidated, &shadows, &validatedShadows); err != nil {
		t.Fatal("inspect the older writer's canonical validation contract", err)
	}
	wantShadows := 0
	if phase == 1 {
		wantShadows = 1
	}
	if !canonicalValidated || shadows != wantShadows || validatedShadows != 0 {
		t.Fatal("two-phase migration lost the validated canonical CHECK or switched before validation")
	}
}

func scimOrganizationSchemaLegacyApplications(t *testing.T, x nativeSCIMRetirementFixture, commit bool) {
	t.Helper()
	f := x.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	raw := scimOrganizationSchemaCascade(t, x)
	changed, err := tx.Exec(f.ctx, scimOrganizationSchemaApplicationSQL, raw, "scim", bytes.Repeat([]byte{0x31}, 16), "2026-11-29 12:00:00+00", []byte{0x61}, int64(7))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("original SCIM application SQL is no longer compatible", err)
	}
	changed, err = tx.Exec(f.ctx, `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=decode(repeat('32',16),'hex'),applied_at='2026-11-29 12:00:00+00',
 authorization_acknowledgement=decode('62','hex'),authorization_ack_key_version=7,
 authorization_ack_batch_command_id=decode(repeat('33',16),'hex')
 WHERE cascade_id=$1 AND generation=1 AND consumer_id='authorization'`, raw)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("original authorization application SQL is no longer compatible", err)
	}
	if commit {
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal("retain pre-expansion applied SCIM and authorization history", err)
		}
	} else if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal("roll back compatibility probes without changing original consumer rows", err)
	}
}

func scimOrganizationSchemaPendingAdmission(t *testing.T, x nativeSCIMRetirementFixture) {
	t.Helper()
	raw := scimOrganizationSchemaCascade(t, x)
	// An original admission retry runs INSERT guards even when its existing
	// pending identity subsequently resolves through ON CONFLICT DO NOTHING.
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT cascade_id,generation,consumer_id,contract_version,contract_fingerprint,'pending'
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='scim/organization'
 ON CONFLICT DO NOTHING`, raw); err != nil {
		t.Fatal("original pending admission retry was rejected", err)
	}
	_, err := x.f.pool.Raw().Exec(x.f.ctx, `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state,applied_command_id,applied_at,scim_acknowledgement,scim_ack_key_version)
 SELECT cascade_id,generation,consumer_id,contract_version,contract_fingerprint,'applied',decode(repeat('31',16),'hex'),'2026-11-29 12:00:00+00'::timestamptz,decode('61','hex'),7
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='scim/organization'
 ON CONFLICT DO NOTHING`, raw)
	scimOrganizationSchemaRejected(t, err)
}

func TestNativeProviderDeletionSCIMOrganizationConsumerMigrationPhasesAndProofShape(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	installNativeSCIMSettlement(t, x)
	f, raw := x.f, scimOrganizationSchemaCascade(t, x)
	history, err := (ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 897, ValidationVersion: 898}).Load(f.ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("load the allocated SCIM organization expansion and validation", err)
	}
	before, layout := nativeSCIMRetirementPreserved(t, x), scimOrganizationSchemaLayout(t, x)
	for phase := 0; phase <= 2; phase++ {
		if phase > 0 {
			if _, err := f.pool.Raw().Exec(f.ctx, history[phase-1].UpSQL()); err != nil {
				t.Fatal("install the next schema phase over actual populated predecessor rows", err)
			}
		}
		scimOrganizationSchemaCanonicalCheck(t, x, phase)
		scimOrganizationSchemaLegacyApplications(t, x, false)
		scimOrganizationSchemaPendingAdmission(t, x)
		if phase < 2 {
			_, err := f.pool.Raw().Exec(f.ctx, scimOrganizationSchemaApplicationSQL, raw, "scim/organization", bytes.Repeat([]byte{0x31}, 16), "2026-11-29 12:00:00+00", []byte{0x61}, int64(7))
			scimOrganizationSchemaRejected(t, err)
		}
		if nativeSCIMRetirementPreserved(t, x) != before || scimOrganizationSchemaLayout(t, x) != layout {
			t.Fatal("schema phase or refused application rewrote retained rows or added a table/proof column")
		}
	}

	for _, scenario := range []struct {
		name     string
		command  []byte
		occurred any
		wire     []byte
		key      any
	}{
		{"missing-command", nil, "2026-11-29 12:00:00+00", []byte{1}, int64(7)},
		{"short-command", bytes.Repeat([]byte{1}, 15), "2026-11-29 12:00:00+00", []byte{1}, int64(7)},
		{"zero-command", make([]byte, 16), "2026-11-29 12:00:00+00", []byte{1}, int64(7)},
		{"missing-time", bytes.Repeat([]byte{1}, 16), nil, []byte{1}, int64(7)},
		{"infinite-time", bytes.Repeat([]byte{1}, 16), "infinity", []byte{1}, int64(7)},
		{"missing-wire", bytes.Repeat([]byte{1}, 16), "2026-11-29 12:00:00+00", nil, int64(7)},
		{"empty-wire", bytes.Repeat([]byte{1}, 16), "2026-11-29 12:00:00+00", []byte{}, int64(7)},
		{"oversized-wire", bytes.Repeat([]byte{1}, 16), "2026-11-29 12:00:00+00", bytes.Repeat([]byte{1}, 376), int64(7)},
		{"missing-key", bytes.Repeat([]byte{1}, 16), "2026-11-29 12:00:00+00", []byte{1}, nil},
		{"zero-key", bytes.Repeat([]byte{1}, 16), "2026-11-29 12:00:00+00", []byte{1}, int64(0)},
		{"overflow-key", bytes.Repeat([]byte{1}, 16), "2026-11-29 12:00:00+00", []byte{1}, int64(4294967296)},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			_, err := f.pool.Raw().Exec(f.ctx, scimOrganizationSchemaApplicationSQL, raw, "scim/organization", scenario.command, scenario.occurred, scenario.wire, scenario.key)
			scimOrganizationSchemaRejected(t, err)
			if nativeSCIMRetirementPreserved(t, x) != before {
				t.Fatal("invalid proof shape changed original consumer or source history")
			}
		})
	}
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "authorization", "authorization/valkey", "audit"} {
		t.Run("isolated-from-"+consumer, func(t *testing.T) {
			_, err := f.pool.Raw().Exec(f.ctx, scimOrganizationSchemaApplicationSQL, raw, consumer, bytes.Repeat([]byte{0x31}, 16), "2026-11-29 12:00:00+00", []byte{0x61}, int64(7))
			scimOrganizationSchemaRejected(t, err)
		})
	}
	for _, mutation := range []string{
		`generation=2`,
		`contract_version=contract_version+1`,
		`contract_fingerprint=sha256('different-contract')`,
		`organization_acknowledgement=decode('01','hex')`,
		`authorization_acknowledgement=decode('01','hex')`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.provider_deletion_consumers
 SET state='applied',applied_command_id=decode(repeat('31',16),'hex'),applied_at='2026-11-29 12:00:00+00',
 scim_acknowledgement=decode('61','hex'),scim_ack_key_version=7,`+mutation+`
 WHERE cascade_id=$1 AND generation=1 AND consumer_id='scim/organization'`, raw)
		scimOrganizationSchemaRejected(t, err)
	}
	if nativeSCIMRetirementPreserved(t, x) != before {
		t.Fatal("foreign consumer or changed frozen scope retained a provisional application")
	}
	for _, boundary := range []struct {
		wire []byte
		key  int64
	}{
		{[]byte{1}, 1}, {bytes.Repeat([]byte{1}, 375), 4294967295},
	} {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		changed, applyErr := tx.Exec(f.ctx, scimOrganizationSchemaApplicationSQL, raw, "scim/organization", bytes.Repeat([]byte{0x31}, 16), "2026-11-29 12:00:00+00", boundary.wire, boundary.key)
		rollbackErr := tx.Rollback(f.ctx)
		if applyErr != nil || changed.RowsAffected() != 1 || rollbackErr != nil {
			t.Fatal("valid proof-shape boundary was rejected", applyErr, rollbackErr)
		}
	}
	wire := []byte{0x61, 0x62, 0x63}
	command := bytes.Repeat([]byte{0x31}, 16)
	changed, err := f.pool.Raw().Exec(f.ctx, scimOrganizationSchemaApplicationSQL, raw, "scim/organization", command, "2026-11-29 12:00:00+00", wire, int64(7))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("validated exact consumer could not retain its first shape-valid application", err)
	}
	var retainedWire, retainedCommand []byte
	var key int64
	var terminal, siblings bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT scim_acknowledgement,scim_ack_key_version,applied_command_id,
 state='applied' AND applied_at='2026-11-29 12:00:00+00'::timestamptz,
 (SELECT count(*)=8 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id<>'scim/organization')
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='scim/organization'`, raw).Scan(&retainedWire, &key, &retainedCommand, &terminal, &siblings); err != nil || !terminal || !siblings || key != 7 || !bytes.Equal(retainedWire, wire) || !bytes.Equal(retainedCommand, command) {
		t.Fatal("exact terminal schema evidence or independent consumer states changed", err)
	}
	committed := nativeSCIMRetirementPreserved(t, x)
	for _, query := range []string{
		`UPDATE sso_providers.provider_deletion_consumers SET scim_acknowledgement=decode('64','hex') WHERE cascade_id=$1 AND consumer_id='scim/organization'`,
		`UPDATE sso_providers.provider_deletion_consumers SET scim_ack_key_version=8 WHERE cascade_id=$1 AND consumer_id='scim/organization'`,
		`UPDATE sso_providers.provider_deletion_consumers SET applied_command_id=decode(repeat('32',16),'hex') WHERE cascade_id=$1 AND consumer_id='scim/organization'`,
		`UPDATE sso_providers.provider_deletion_consumers SET consumer_id='authorization/valkey' WHERE cascade_id=$1 AND consumer_id='scim/organization'`,
		`DELETE FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id='scim/organization'`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, query, raw)
		scimOrganizationSchemaRejected(t, err)
	}
	if nativeSCIMRetirementPreserved(t, x) != committed {
		t.Fatal("terminal mutation rewrote applied proof or retained source history")
	}
}

func TestNativeProviderDeletionSCIMOrganizationConsumerMigrationPreservesAppliedPredecessorHistory(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	installNativeSCIMSettlement(t, x)
	scimOrganizationSchemaLegacyApplications(t, x, true)
	before, layout := nativeSCIMRetirementPreserved(t, x), scimOrganizationSchemaLayout(t, x)
	history, err := (ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 897, ValidationVersion: 898}).Load(x.f.ctx)
	if err != nil || len(history) != 2 {
		t.Fatal(err)
	}
	for i, migration := range history {
		if _, err := x.f.pool.Raw().Exec(x.f.ctx, migration.UpSQL()); err != nil {
			t.Fatal("migrate populated applied SCIM and authorization proofs", err)
		}
		scimOrganizationSchemaCanonicalCheck(t, x, i+1)
		if nativeSCIMRetirementPreserved(t, x) != before || scimOrganizationSchemaLayout(t, x) != layout {
			t.Fatal("migration changed original applied proofs, pending rows, history or physical columns")
		}
	}
}
