//go:build integration

package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestDirectorySyncSourceRetirementMigrationSource(t *testing.T) {
	for _, version := range []migrations.Version{700, migrations.Version(math.MaxInt64)} {
		steps, err := (DirectorySyncSourceRetirementMigrationSource{Version: version}).Load(t.Context())
		if err != nil || len(steps) != 1 {
			t.Fatal("load detached source retirement migration", err)
		}
		step := steps[0]
		if step.Version() != version || step.Name() != "sso_directory_sync_source_retirements" ||
			step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("source retirement must have its own forward-only transactional version")
		}
	}
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		if steps, err := (DirectorySyncSourceRetirementMigrationSource{Version: version}).Load(t.Context()); steps != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("invalid migration version returned history", version, err)
		}
	}
	source := DirectorySyncSourceRetirementMigrationSource{Version: 700}
	if steps, err := source.Load(nil); steps != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil context returned migration history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(ctx); steps != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context returned migration history", err)
	}
}

func TestDirectorySyncSourceRetirementFencesExactLegacyWriterAndPreservesHistory(t *testing.T) {
	f := newDirectoryRetirementFixture(t)
	original := directoryRetirementID(t)
	if _, err := f.conn.Exec(f.ctx, directoryRetirementGenerationInsertSQL, "tenant", "org", "provider", "retired", "1", original, "finished"); err != nil {
		t.Fatal("seed settled pre-migration generation", err)
	}
	before := f.history(t)
	f.install(t)
	if got := f.history(t); got != before {
		t.Fatal("installation changed the provider or existing generation history")
	}
	f.retire(t, "retired")
	if got := f.history(t); got != before {
		t.Fatal("retirement evidence changed the provider or existing generation history")
	}
	_, err := f.conn.Exec(f.ctx, directoryRetirementGenerationInsertSQL, "tenant", "org", "provider", "retired", "2", directoryRetirementID(t), "running")
	requireDirectoryRetirementError(t, err, "23514", "sso_directory_sync_source_retirement_guard")

	for _, source := range [][4]string{
		{"tenant", "org", "provider", "sibling"},
		{"tenant", "org", "other-provider", "retired"},
		{"tenant", "other-org", "provider", "retired"},
		{"other-tenant", "org", "provider", "retired"},
	} {
		if _, err := f.conn.Exec(f.ctx, directoryRetirementGenerationInsertSQL, source[0], source[1], source[2], source[3], "1", directoryRetirementID(t), "running"); err != nil {
			t.Fatal("retirement denied a distinct source", source, err)
		}
	}
	_, err = f.conn.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET connection_id='retired',generation=2
 WHERE tenant_id='tenant' AND organization_id='org' AND provider_id='provider' AND connection_id='sibling'`)
	requireDirectoryRetirementError(t, err, "23514", "sso_directory_sync_source_retirement_guard")
	_, err = f.conn.Exec(f.ctx, directoryRetirementGenerationInsertSQL, "tenant", "org", "absent", "retired", "1", directoryRetirementID(t), "running")
	requireDirectoryRetirementError(t, err, "23503", "sso_directory_sync_source_retirement_provider")
	if tag, err := f.conn.Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET version=version+1 WHERE generation_id=$1`, original); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retirement prevented ordinary retained-generation updates", err)
	}
	var retained, inserted int
	if err := f.conn.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE generation<>1)
 FROM sso_providers.directory_sync_generations WHERE tenant_id='tenant' AND organization_id='org'
 AND provider_id='provider' AND connection_id='retired'`).Scan(&retained, &inserted); err != nil || retained != 1 || inserted != 0 {
		t.Fatal("denied insertion or source-key update changed retained history", retained, inserted, err)
	}
}

func TestDirectorySyncSourceRetirementRejectsMalformedAndMutableProof(t *testing.T) {
	f := newDirectoryRetirementFixture(t)
	f.install(t)
	valid := func() []any {
		return []any{"tenant", "org", "provider", "source", directoryRetirementID(t), "1", directoryRetirementID(t), []byte{1}, int64(1), "2026-11-30T00:00:00Z"}
	}
	for _, test := range []struct {
		name  string
		index int
		value any
		code  string
	}{
		{"empty tenant", 0, "", "23514"}, {"long tenant", 0, strings.Repeat("t", 129), "23514"},
		{"empty organization", 1, "", "23514"}, {"long organization", 1, strings.Repeat("o", 129), "23514"},
		{"empty provider", 2, "", "23514"}, {"long provider", 2, strings.Repeat("p", 129), "23514"},
		{"missing local provider", 2, "absent", "23503"},
		{"empty connection", 3, "", "23514"}, {"long connection", 3, strings.Repeat("c", 129), "23514"},
		{"zero cascade", 4, strings.Repeat("A", 22), "23514"}, {"noncanonical cascade", 4, "AQEBAQEBAQEBAQEBAQEBAR", "23514"},
		{"short cascade", 4, "short", "23514"}, {"zero generation", 5, "0", "23514"}, {"negative generation", 5, "-1", "23514"},
		{"generation overflow", 5, "18446744073709551616", "23514"},
		{"zero command", 6, strings.Repeat("A", 22), "23514"}, {"noncanonical command", 6, "AQEBAQEBAQEBAQEBAQEBAR", "23514"},
		{"short command", 6, "short", "23514"},
		{"missing acknowledgement", 7, nil, "23502"}, {"empty acknowledgement", 7, []byte{}, "23514"}, {"large acknowledgement", 7, make([]byte, 1025), "23514"},
		{"zero key", 8, int64(0), "23514"}, {"negative key", 8, int64(-1), "23514"}, {"key overflow", 8, int64(4294967296), "23514"},
		{"infinite time", 9, "infinity", "23514"}, {"negative infinite time", 9, "-infinity", "23514"},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := valid()
			args[test.index] = test.value
			_, err := f.conn.Exec(f.ctx, directoryRetirementInsertSQL, args...)
			requireDirectoryRetirementError(t, err, test.code, "")
		})
	}
	// NOT NULL is part of every proof field, independently of each CHECK.
	for index := range 10 {
		args := valid()
		args[index] = nil
		_, err := f.conn.Exec(f.ctx, directoryRetirementInsertSQL, args...)
		requireDirectoryRetirementError(t, err, "23502", "")
	}
	accepted := valid()
	accepted[5], accepted[7], accepted[8] = "18446744073709551615", make([]byte, 1024), int64(4294967295)
	if _, err := f.conn.Exec(f.ctx, directoryRetirementInsertSQL, accepted...); err != nil {
		t.Fatal("valid upper bounds were rejected", err)
	}
	for _, duplicate := range []string{"source", "cascade generation", "command"} {
		args := valid()
		args[3] = "sibling"
		switch duplicate {
		case "source":
			args[3] = accepted[3]
		case "cascade generation":
			args[4], args[5] = accepted[4], accepted[5]
		case "command":
			args[6] = accepted[6]
		}
		_, err := f.conn.Exec(f.ctx, directoryRetirementInsertSQL, args...)
		requireDirectoryRetirementError(t, err, "23505", "")
	}
	for _, statement := range []string{
		`UPDATE sso_providers.directory_sync_source_retirements SET acknowledgement=acknowledgement`,
		`UPDATE sso_providers.directory_sync_source_retirements SET connection_id='renamed'`,
		`DELETE FROM sso_providers.directory_sync_source_retirements`,
		`TRUNCATE sso_providers.directory_sync_source_retirements`,
	} {
		_, err := f.conn.Exec(f.ctx, statement)
		requireDirectoryRetirementError(t, err, "23514", "sso_directory_sync_source_retirements_immutable")
	}
	var count int
	if err := f.conn.QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.directory_sync_source_retirements`).Scan(&count); err != nil || count != 1 {
		t.Fatal("rejected proof mutation changed retained retirement", count, err)
	}
}

func TestDirectorySyncSourceRetirementWaitedInsertSeesCommittedProof(t *testing.T) {
	f := newDirectoryRetirementFixture(t)
	f.install(t)
	owner, err := f.conn.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Rollback(f.ctx) }()
	if _, err := owner.Exec(f.ctx, directoryRetirementProviderLockSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(f.ctx, directoryRetirementInsertSQL, "tenant", "org", "provider", "retired", directoryRetirementID(t), "1", directoryRetirementID(t), []byte{1}, int64(1), "2026-11-30T00:00:00Z"); err != nil {
		t.Fatal("store uncommitted proof under the existing provider lock", err)
	}
	writer := f.connection(t)
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	result, done := make(chan error, 1), make(chan struct{})
	id := directoryRetirementID(t)
	defer func() {
		cancel()
		_ = owner.Rollback(f.ctx)
		<-done
	}()
	go func() {
		defer close(done)
		_, err := writer.Exec(ctx, directoryRetirementGenerationInsertSQL, "tenant", "org", "provider", "retired", "1", id, "running")
		result <- err
	}()
	waitDirectoryRetirementLock(t, ctx, f.conn, writer.PgConn().PID(), result)
	if err := owner.Commit(ctx); err != nil {
		t.Fatal("commit proof while legacy insertion waits", err)
	}
	select {
	case err := <-result:
		requireDirectoryRetirementError(t, err, "23514", "sso_directory_sync_source_retirement_guard")
	case <-ctx.Done():
		t.Fatal("waiting insertion did not finish", ctx.Err())
	}
}

func TestDirectorySyncSourceRetirementProviderLockWaitsForAdmittedGeneration(t *testing.T) {
	f := newDirectoryRetirementFixture(t)
	f.install(t)
	writer, err := f.conn.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(f.ctx) }()
	if _, err := writer.Exec(f.ctx, directoryRetirementGenerationInsertSQL, "tenant", "org", "provider", "retired", "1", directoryRetirementID(t), "running"); err != nil {
		t.Fatal(err)
	}
	owner := f.connection(t)
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	ownerTx, err := owner.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	result, done := make(chan error, 1), make(chan struct{})
	defer func() {
		cancel()
		_ = writer.Rollback(f.ctx)
		<-done
		_ = ownerTx.Rollback(f.ctx)
	}()
	go func() {
		defer close(done)
		_, err := ownerTx.Exec(ctx, directoryRetirementProviderLockSQL)
		result <- err
	}()
	observer := f.connection(t)
	waitDirectoryRetirementLock(t, ctx, observer, owner.PgConn().PID(), result)
	if err := writer.Commit(ctx); err != nil {
		t.Fatal("commit the admitted generation", err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal("provider lock failed after generation committed", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// This is the finalizer's required observation, not a finalizer implementation:
	// it must not write a retirement while any version of this source is open.
	var open bool
	if err := ownerTx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM sso_providers.directory_sync_generations
 WHERE tenant_id='tenant' AND organization_id='org' AND provider_id='provider' AND connection_id='retired'
 AND state IN ('running','reconciling','canceling'))`).Scan(&open); err != nil || !open {
		t.Fatal("provider-first retirement lock missed the committed open generation", err)
	}
}

func TestDirectorySyncSourceRetirementFailsClosedForStaleIsolation(t *testing.T) {
	for _, isolation := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
		t.Run(string(isolation), func(t *testing.T) {
			f := newDirectoryRetirementFixture(t)
			f.install(t)
			stale := f.connection(t)
			tx, err := stale.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: isolation})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			var count int
			if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.directory_sync_source_retirements`).Scan(&count); err != nil || count != 0 {
				t.Fatal("establish pre-retirement snapshot", err)
			}
			f.retire(t, "retired")
			if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.directory_sync_source_retirements`).Scan(&count); err != nil || count != 0 {
				t.Fatal("fixture did not retain a stale proof snapshot", err)
			}
			_, err = tx.Exec(f.ctx, directoryRetirementGenerationInsertSQL, "tenant", "org", "provider", "retired", "1", directoryRetirementID(t), "running")
			requireDirectoryRetirementError(t, err, "0A000", "sso_directory_sync_source_retirement_isolation")
		})
	}
}

const directoryRetirementGenerationInsertSQL = `INSERT INTO sso_providers.directory_sync_generations
 (tenant_id,organization_id,provider_id,connection_id,generation,generation_id,provider_version,mapping_version,mode,state,checkpoint,initial_checkpoint)
 VALUES($1,$2,$3,$4,$5::numeric,$6,1,1,'apply',$7,decode(repeat('01',32),'hex'),decode(repeat('01',32),'hex'))`

const directoryRetirementInsertSQL = `INSERT INTO sso_providers.directory_sync_source_retirements
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 VALUES($1,$2,$3,$4,$5,$6::numeric,$7,$8,$9,$10::text::timestamptz)`

const directoryRetirementProviderLockSQL = `SELECT 1 FROM sso_providers.providers
 WHERE tenant_id='tenant' AND organization_id='org' AND provider_id='provider' FOR NO KEY UPDATE`

type directoryRetirementFixture struct {
	ctx  context.Context
	conn *pgx.Conn
}

func newDirectoryRetirementFixture(t *testing.T) directoryRetirementFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	f := directoryRetirementFixture{ctx: ctx, conn: samlSubjectQueryDatabase(t, ctx)}
	var isolation string
	if err := f.conn.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation); err != nil || isolation != "read committed" {
		t.Fatal("legacy writer fixture requires PostgreSQL's read committed default", isolation, err)
	}
	for _, source := range []migrations.Source{ProviderMigrationSource{Version: 320}, DirectorySyncGenerationMigrationSource{Version: 699}} {
		applyDirectoryRetirementMigration(t, f, source)
	}
	if _, err := f.conn.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains)
 SELECT tenant,organization,provider,sha256(convert_to(provider,'UTF8')),decode('01','hex'),1,1
 FROM (VALUES ('tenant','org','provider'),('tenant','org','other-provider'),
 ('tenant','other-org','provider'),('other-tenant','org','provider')) AS fixture(tenant,organization,provider)`); err != nil {
		t.Fatal("seed exact source and neighboring provider owners", err)
	}
	return f
}

func (f directoryRetirementFixture) install(t *testing.T) {
	t.Helper()
	applyDirectoryRetirementMigration(t, f, DirectorySyncSourceRetirementMigrationSource{Version: 700})
}

func applyDirectoryRetirementMigration(t *testing.T, f directoryRetirementFixture, source migrations.Source) {
	t.Helper()
	steps, err := source.Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load exact migration", err)
	}
	if err := pgx.BeginFunc(f.ctx, f.conn, func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, steps[0].UpSQL())
		return err
	}); err != nil {
		t.Fatal("install exact forward migration", steps[0].Version(), err)
	}
}

func (f directoryRetirementFixture) retire(t *testing.T, connection string) {
	t.Helper()
	if _, err := f.conn.Exec(f.ctx, directoryRetirementInsertSQL, "tenant", "org", "provider", connection, directoryRetirementID(t), "1", directoryRetirementID(t), []byte{1}, int64(1), "2026-11-30T00:00:00Z"); err != nil {
		t.Fatal("persist exact-source retirement proof", err)
	}
}

func (f directoryRetirementFixture) history(t *testing.T) string {
	t.Helper()
	var history string
	if err := f.conn.QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 (SELECT jsonb_agg(to_jsonb(g) ORDER BY generation_id) FROM sso_providers.directory_sync_generations g))::text`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	return history
}

func (f directoryRetirementFixture) connection(t *testing.T) *pgx.Conn {
	t.Helper()
	conn, err := pgx.ConnectConfig(f.ctx, f.conn.Config().Copy())
	if err != nil {
		t.Fatal("open second exact-fixture connection", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Close(ctx); err != nil {
			t.Error("close retirement fixture connection", err)
		}
	})
	return conn
}

func directoryRetirementID(t *testing.T) string {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return string(id)
}

func requireDirectoryRetirementError(t *testing.T, err error, code, constraint string) {
	t.Helper()
	var violation *pgconn.PgError
	if !errors.As(err, &violation) || violation.Code != code || (constraint != "" && violation.ConstraintName != constraint) {
		t.Fatalf("expected retirement error %s (%s), got %v", code, constraint, err)
	}
}

func waitDirectoryRetirementLock(t *testing.T, ctx context.Context, observer *pgx.Conn, pid uint32, result <-chan error) {
	t.Helper()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case err := <-result:
			t.Fatal("operation finished before the exact provider lock resolved", err)
		case <-ctx.Done():
			t.Fatal("operation did not wait on the existing provider lock", ctx.Err())
		case <-poll.C:
			var waiting bool
			if err := observer.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1::integer))>0`, int32(pid)).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
		}
	}
}
