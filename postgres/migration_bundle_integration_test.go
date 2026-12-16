//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestMigrationBundleRefusesNoTransactionMigration(t *testing.T) {
	for name, header := range map[string]string{
		"canonical":            "-- +migrations NoTransaction\n",
		"carriage returns":     "-- +migrations NoTransaction\r\n",
		"leading blank lines":  "\n\n-- +migrations NoTransaction\n",
		"leading blank and CR": "\r\n-- +migrations NoTransaction\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			files := fstest.MapFS{
				"001_table.sql": {Data: []byte("-- +migrations Up\nCREATE TABLE t(id int);\n-- +migrations Down\n")},
				"002_index.sql": {Data: []byte(header + "-- +migrations Up\nCREATE INDEX CONCURRENTLY t_id ON t(id);\n-- +migrations Down\n")},
			}
			loaded, err := loadNativeMigrations(files)
			if err != nil {
				t.Fatal("parse native migrations", err)
			}
			if _, err := bundleSQL(loaded, ""); !errors.Is(err, errNoTransactionInBundle) || !strings.Contains(err.Error(), "2_index") {
				t.Fatal("a NoTransaction migration joined a transactional bundle", err)
			}
			transactional, concurrent := splitNoTransaction(loaded)
			sql, err := bundleSQL(transactional, "")
			if err != nil || !strings.Contains(sql, "CREATE TABLE t") || strings.Contains(sql, "CONCURRENTLY") {
				t.Fatal("the transactional part kept the NoTransaction migration", err)
			}
			if len(concurrent) != 1 || concurrent[0].Version() != 2 || concurrent[0].Name() != "index" ||
				concurrent[0].TransactionMode() != migrations.TransactionModeNone ||
				!strings.Contains(concurrent[0].UpSQL(), "CREATE INDEX CONCURRENTLY") {
				t.Fatalf("the NoTransaction migration was not separated: %+v", concurrent)
			}
		})
	}
}

func TestCapabilityMigrationsCoverEveryFileOnce(t *testing.T) {
	entries, err := fs.ReadDir(capabilitypg.Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, entry := range entries {
		want = append(want, strings.TrimSuffix(entry.Name(), ".sql"))
	}
	loaded, err := loadNativeMigrations(capabilitypg.Migrations())
	if err != nil {
		t.Fatal(err)
	}
	transactional, concurrent := splitNoTransaction(loaded)
	bundle, installed := capabilityMigrations(t, 327, "native_sso_login_capability")
	if len(concurrent) == 0 || len(installed) != len(concurrent) {
		t.Fatal("the capability store's NoTransaction migrations disappeared")
	}
	width := len(strings.SplitN(want[0], "_", 2)[0])
	var got []string
	for _, m := range transactional {
		if m.TransactionMode() != migrations.TransactionModeDefault || !strings.Contains(bundle.UpSQL(), m.UpSQL()) {
			t.Fatalf("transactional migration %d_%s is missing from the bundle", m.Version(), m.Name())
		}
		got = append(got, fmt.Sprintf("%0*d_%s", width, m.Version(), m.Name()))
	}
	for i, m := range installed {
		if m.TransactionMode() != migrations.TransactionModeNone || strings.Contains(bundle.UpSQL(), m.UpSQL()) ||
			m.Version() != concurrent[i].Version() || m.UpSQL() != concurrent[i].UpSQL() {
			t.Fatalf("NoTransaction migration %d_%s is wrapped in the bundle or not installed separately", m.Version(), m.Name())
		}
		got = append(got, fmt.Sprintf("%0*d_%s", width, m.Version(), m.Name()))
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("bundle and concurrent migrations do not cover each capability file once: got %v want %v", got, want)
	}
	if bundle.TransactionMode() != migrations.TransactionModeDefault || strings.Contains(bundle.UpSQL(), "CONCURRENTLY") {
		t.Fatal("the capability bundle wraps a concurrent index in a transaction")
	}
}

func TestNativeCapabilityConcurrentIndexInstallsValid(t *testing.T) {
	x := newProviderEnableFixtureForTenant(t, discoveryFixtureTenant,
		riskpg.DurableCounterMigrationSource{Schema: providerLoginRiskSchema, Version: 318},
	)
	installProviderLoginStartMigrations(t, x.f)
	var valid bool
	err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT i.indisvalid FROM pg_index i
 JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relname = 'capability_privacy_download_supersession_candidates'`).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("the capability's concurrent index is missing or invalid", err)
	}
}

func TestDropOwnedDatabaseSurvivesOpenConnectionsAndMissingRoles(t *testing.T) {
	dsn := os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Fatal("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN must identify the task-owned isolated PostgreSQL fixture")
	}
	ctx := t.Context()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("isolated PostgreSQL unavailable", err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	suffix := strings.ToLower(strings.ReplaceAll(string(commandID(t)), "-", "_"))
	name, role := "sso_drop_test_"+suffix, "sso_drop_role_"+suffix
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = name
	leaked, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = leaked.Close(context.Background()) }()

	dropOwnedDatabase(t, dsn, name, role, "sso_drop_role_never_created_"+suffix)

	var databases, roles int
	if err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_database WHERE datname=$1), (SELECT count(*) FROM pg_roles WHERE rolname=$2)`, name, role).Scan(&databases, &roles); err != nil || databases != 0 || roles != 0 {
		t.Fatal("an open connection leaked the owned database or its role", databases, roles, err)
	}
}

func TestLoopbackFixtureRefusesFallbackHosts(t *testing.T) {
	for dsn, want := range map[string]bool{
		"postgres://postgres@127.0.0.1:5432/postgres":                 true,
		"postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable": true,
		"postgres://postgres@127.0.0.1:5432/postgres?sslmode=prefer":  true,
		"postgres://postgres@127.0.0.1:5432,127.0.0.1:5433/postgres":  false,
		"postgres://postgres@127.0.0.1:5432,db.example:5432/postgres": false,
		"postgres://postgres@db.example:5432/postgres":                false,
		"host=127.0.0.1,db.example port=5432 user=postgres":           false,
	} {
		config, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(dsn, err)
		}
		if got := isLoopbackFixture(config); got != want {
			t.Fatalf("%s: loopback fixture = %v, want %v", dsn, got, want)
		}
	}
}
