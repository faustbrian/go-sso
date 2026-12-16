//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"strconv"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// These tests exercise the actual bundled migration, including its replacement
// trigger. SQL validates shape and transition custody, not envelope authenticity
// or administrator authorization; the native owner supplies the initial bytes.
type directoryStartMigrationFixture struct {
	x          directoryGroupApplyFixture
	historical ssopg.DirectorySyncGeneration
	selectedID string
	connection string
	epoch      string
	deadline   time.Time
	selector   []byte
	state      string
	version    string
	terminal   []byte
	pending    []byte
	original   []byte
	selected   []byte
}

func newDirectoryStartMigrationFixture(t *testing.T) directoryStartMigrationFixture {
	t.Helper()
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	historical := x.start(t)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	custody, err := (ssopg.DirectorySyncMixedCustodyMigrationSource{Version: 700}).Load(f.ctx)
	if err != nil || len(custody) != 1 {
		t.Fatal("load pending-original prerequisite", err)
	}
	frontier, err := (ssopg.DirectorySyncSourcePassFrontierMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(frontier) != 1 {
		t.Fatal("load actual source-pass migration", err)
	}
	for _, sql := range []string{custody[0].UpSQL(), frontier[0].UpSQL()} {
		if _, err := tx.Exec(f.ctx, sql); err != nil {
			t.Fatal("expand populated generation foundation", err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_connection_version IS NULL
 AND source_pass_epoch IS NULL AND source_pass_valid_until IS NULL AND source_pass_phase IS NULL
 AND source_pass_cursor IS NULL AND source_pass_terminal IS NULL AND source_pass_pending_page IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(historical.ID)).Scan(&absent); err != nil || !absent {
		t.Fatal("populated default generation acquired selected source custody", err)
	}
	current, err := x.sync.Status(f.ctx, historical.ID)
	if err != nil || current != historical {
		t.Fatal("nullable expansion changed incumbent generation", err)
	}
	// Close the ordinary generation so a distinct SQL-only insertion can use
	// the same real source scope without weakening its one-open-generation key.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state='canceled',version=version+1 WHERE generation_id=$1`, string(historical.ID)); err != nil {
		t.Fatal("ordinary profile could not close after expansion", err)
	}
	original, err := x.groups.ObserveDirectorySource(f.ctx, x.scope)
	if err != nil {
		t.Fatal("observe native fixture source", err)
	}
	bindings, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	start, err := x.groups.PrepareDirectoryUserInventoryStart(f.ctx, original)
	if err != nil {
		t.Fatal("prepare real before-first fixture", err)
	}
	selector, err := x.groups.SealDirectoryUserInventoryStart(f.ctx, start)
	if err != nil || len(selector) == 0 || len(selector) > 8192 {
		t.Fatal("seal bounded native before-first fixture", err)
	}
	t.Cleanup(func() { clear(selector) })
	page, err := x.groups.ReadSealedDirectoryUserInventoryStart(f.ctx, selector,
		scim.SnapshotBudget{Resources: 1, Bytes: scim.DefaultLimits().SnapshotBytes})
	if err != nil || page.Epoch.Revision == 0 {
		t.Fatal("read fixture epoch without advancing SSO", err)
	}
	return directoryStartMigrationFixture{x: x, historical: historical, selectedID: string(commandID(t)),
		connection: strconv.FormatUint(bindings.ConnectionVersion, 10), epoch: strconv.FormatUint(page.Epoch.Revision, 10),
		deadline: bindings.ValidUntil.Truncate(time.Microsecond), selector: selector, state: "running", version: "1"}
}

func (s directoryStartMigrationFixture) insert(t *testing.T, tx pgx.Tx) error {
	t.Helper()
	// SELECT retains the real provider foreign-key scope and checkpoints.
	_, err := tx.Exec(s.x.provider.f.ctx, `INSERT INTO sso_providers.directory_sync_generations
 (tenant_id,organization_id,provider_id,connection_id,generation,generation_id,provider_version,mapping_version,
 mode,state,version,checkpoint,initial_checkpoint,source_pass_connection_version,source_pass_epoch,
 source_pass_valid_until,source_pass_phase,source_pass_cursor,source_pass_terminal,pending_batch,pending_original,source_pass_pending_page)
 SELECT tenant_id,organization_id,provider_id,connection_id,generation+1,$2,provider_version,mapping_version,
 mode,$7,$8::numeric,checkpoint,initial_checkpoint,$3::numeric,$4::numeric,$5,'users-start',$6,$9,$10,$11,$12
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(s.historical.ID), s.selectedID, s.connection, s.epoch, s.deadline, s.selector,
		s.state, s.version, s.terminal, s.pending, s.original, s.selected)
	return err
}

func (s directoryStartMigrationFixture) begin(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := s.x.provider.f.pool.Raw().Begin(s.x.provider.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(s.x.provider.f.ctx) })
	return tx
}

func assertDirectoryStartMigrationCheck(t *testing.T, err error) {
	t.Helper()
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "23514" {
		t.Fatal("expected source-pass storage check violation", err)
	}
}

func (s directoryStartMigrationFixture) rejectUpdate(t *testing.T, tx pgx.Tx, changes string) {
	t.Helper()
	ctx := s.x.provider.f.ctx
	var before, after string
	query := `SELECT row_to_json(g)::text FROM sso_providers.directory_sync_generations g WHERE generation_id=$1`
	if err := tx.QueryRow(ctx, query, s.selectedID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT start_migration_denial"); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET `+changes+` WHERE generation_id=$1`, s.selectedID)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "23514" {
		t.Fatal("expected check violation for mutation", changes, err)
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT start_migration_denial"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT start_migration_denial"); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, query, s.selectedID).Scan(&after); err != nil || before != after {
		t.Fatal("rejected storage mutation changed retained predecessor", err)
	}
}

func TestNativeDirectorySourcePassStartMigrationRetainsBoundedInitialCustody(t *testing.T) {
	s := newDirectoryStartMigrationFixture(t)
	tx := s.begin(t)
	if err := s.insert(t, tx); err != nil {
		t.Fatal("migration rejected selected Start insertion with native before-first bytes", err)
	}
	var version, connection, epoch, phase string
	var deadline time.Time
	var cursor, terminal, pending, original, selected []byte
	err := tx.QueryRow(s.x.provider.f.ctx, `SELECT version::text,source_pass_connection_version::text,
 source_pass_epoch::text,source_pass_valid_until,source_pass_phase,source_pass_cursor,source_pass_terminal,
 pending_batch,pending_original,source_pass_pending_page FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, s.selectedID).
		Scan(&version, &connection, &epoch, &deadline, &phase, &cursor, &terminal, &pending, &original, &selected)
	if err != nil || version != "1" || connection != s.connection || epoch != s.epoch || !deadline.Equal(s.deadline) ||
		phase != "users-start" || !bytes.Equal(cursor, s.selector) || terminal != nil || pending != nil || original != nil || selected != nil {
		t.Fatal("SQL did not retain exact initial custody without terminal or pending work", err)
	}
	// SQL's byte limit is structural, not a claim that arbitrary bytes can be
	// opened by the native owner. Re-insert at the inclusive storage boundary.
	if _, err := tx.Exec(s.x.provider.f.ctx, `DELETE FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, s.selectedID); err != nil {
		t.Fatal(err)
	}
	s.selector = bytes.Repeat([]byte{0xab}, 8192)
	if err := s.insert(t, tx); err != nil {
		t.Fatal("SQL rejected inclusive 8192-byte storage shape", err)
	}
}

func TestNativeDirectorySourcePassStartMigrationRejectsMalformedInitialWrites(t *testing.T) {
	s := newDirectoryStartMigrationFixture(t)
	for _, test := range []struct {
		name string
		edit func(*directoryStartMigrationFixture)
	}{
		{"missing cursor", func(s *directoryStartMigrationFixture) { s.selector = nil }},
		{"empty cursor", func(s *directoryStartMigrationFixture) { s.selector = []byte{} }},
		{"oversized cursor", func(s *directoryStartMigrationFixture) { s.selector = bytes.Repeat([]byte{1}, 8193) }},
		{"zero connection version", func(s *directoryStartMigrationFixture) { s.connection = "0" }},
		{"zero epoch", func(s *directoryStartMigrationFixture) { s.epoch = "0" }},
		{"zero generation version", func(s *directoryStartMigrationFixture) { s.version = "0" }},
		{"expired deadline", func(s *directoryStartMigrationFixture) { s.deadline = time.Now().UTC().Add(-time.Minute) }},
		{"terminal confused with start", func(s *directoryStartMigrationFixture) { s.terminal = []byte{1} }},
		{"closed generation", func(s *directoryStartMigrationFixture) { s.state = "canceled" }},
		{"pending batch", func(s *directoryStartMigrationFixture) { s.pending = bytes.Repeat([]byte{1}, 32) }},
		{"pending original", func(s *directoryStartMigrationFixture) { s.original = []byte{1} }},
		{"selected pending page", func(s *directoryStartMigrationFixture) { s.selected = bytes.Repeat([]byte{1}, 32) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := s
			test.edit(&candidate)
			tx := candidate.begin(t)
			assertDirectoryStartMigrationCheck(t, candidate.insert(t, tx))
		})
	}
}

func TestNativeDirectorySourcePassStartMigrationAllowsOnlyExactForwardTransition(t *testing.T) {
	s := newDirectoryStartMigrationFixture(t)
	for _, phase := range []string{"users", "groups-start"} {
		t.Run(phase, func(t *testing.T) {
			tx := s.begin(t)
			if err := s.insert(t, tx); err != nil {
				t.Fatal("install initial selected SQL predecessor", err)
			}
			// These bounded opaque successor values exercise only SQL shape.
			next := "source_pass_phase='users',source_pass_cursor=decode('ab','hex')"
			if phase == "groups-start" {
				next = "source_pass_phase='groups-start',source_pass_cursor=NULL,source_pass_terminal=decode('cd','hex')"
			}
			for _, mutation := range []string{
				next,
				"version=version+2," + next,
				"version=version+1,source_pass_epoch=source_pass_epoch+1," + next,
				"version=version+1,source_pass_connection_version=source_pass_connection_version+1," + next,
				"version=version+1,source_pass_valid_until=source_pass_valid_until+interval '1 second'," + next,
				"version=version+1,source_pass_valid_until=clock_timestamp()-interval '1 second'," + next,
				"version=version+1,checkpoint=decode(repeat('fe',32),'hex')," + next,
				"version=version+1,state='canceled'," + next,
				"version=version+1,pending_original=decode('ab','hex')," + next,
				"version=version+1,pending_batch=decode(repeat('ab',32),'hex')," + next,
				"version=version+1,connection_id=connection_id||'-foreign'," + next,
				"version=version+1,tenant_id=tenant_id||'-foreign'," + next,
				"version=version+1,organization_id=organization_id||'-foreign'," + next,
				"version=version+1,provider_id=provider_id||'-foreign'," + next,
				"version=version+1,generation=generation+1," + next,
				"version=version+1,mapping_version=mapping_version+1," + next,
				"version=version+1,provider_version=provider_version+1," + next,
				"version=version+1,mode='dry-run'," + next,
			} {
				s.rejectUpdate(t, tx, mutation)
			}
			for _, mutation := range []string{
				"version=version+1,source_pass_cursor=NULL",
				"version=version+1,source_pass_terminal=decode('ab','hex')",
				"version=version+1,source_pass_phase='users',source_pass_cursor=NULL",
				"version=version+1,source_pass_phase='groups-start',source_pass_cursor=NULL,source_pass_terminal=NULL",
				"version=version+1,source_pass_phase='inventory-exhausted',source_pass_cursor=NULL,source_pass_terminal=decode('ab','hex')",
				"version=version+1,source_pass_cursor=decode('ab','hex')",
				"version=version+1,source_pass_connection_version=NULL,source_pass_epoch=NULL,source_pass_valid_until=NULL,source_pass_phase=NULL,source_pass_cursor=NULL",
			} {
				s.rejectUpdate(t, tx, mutation)
			}
			ctx := s.x.provider.f.ctx
			if tag, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1,`+next+` WHERE generation_id=$1`, s.selectedID); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("exact initial-to-successor storage transition failed", err)
			}
			var exact bool
			if err := tx.QueryRow(ctx, `SELECT version=2 AND source_pass_phase=$2 AND source_pass_connection_version=$3::numeric
 AND source_pass_epoch=$4::numeric AND source_pass_valid_until=$5 AND checkpoint=initial_checkpoint
 AND pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, s.selectedID, phase, s.connection, s.epoch, s.deadline).Scan(&exact); err != nil || !exact {
				t.Fatal("successor changed original epoch, deadline or checkpoint, or skipped a version", err)
			}
			s.rejectUpdate(t, tx, "version=version+1,source_pass_phase='users-start',source_pass_cursor=decode('ab','hex'),source_pass_terminal=NULL")
		})
	}
}

func TestNativeDirectorySourcePassStartMigrationRejectsLateInstallationWithoutSelectingDefaultProfile(t *testing.T) {
	s := newDirectoryStartMigrationFixture(t)
	tx := s.begin(t)
	ctx := s.x.provider.f.ctx
	// An ordinary generation remains nullable and running. It cannot retroactively
	// claim the Start-only selector through an otherwise well-formed version CAS.
	if _, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET state='running',version=version+1 WHERE generation_id=$1`, string(s.historical.ID)); err != nil {
		t.Fatal("ordinary default profile stopped accepting unchanged-null frontier", err)
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT late_start_installation"); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1,
 source_pass_connection_version=$2::numeric,source_pass_epoch=$3::numeric,source_pass_valid_until=$4,
 source_pass_phase='users-start',source_pass_cursor=$5 WHERE generation_id=$1`,
		string(s.historical.ID), s.connection, s.epoch, s.deadline, s.selector)
	assertDirectoryStartMigrationCheck(t, err)
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT late_start_installation"); err != nil {
		t.Fatal(err)
	}
	// The pre-existing opt-in users initializer still has its original NULL
	// cursor shape; the new Start-only phase must not change that contract.
	if _, err := tx.Exec(ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1,
 source_pass_connection_version=$2::numeric,source_pass_epoch=$3::numeric,source_pass_valid_until=$4,
 source_pass_phase='users' WHERE generation_id=$1`,
		string(s.historical.ID), s.connection, s.epoch, s.deadline); err != nil {
		t.Fatal("existing ordinary users initialization changed semantics", err)
	}
}
