//go:build integration

package postgres_test

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestMigrationBundleRefusesNoTransactionMigration(t *testing.T) {
	files := fstest.MapFS{
		"001_table.sql": {Data: []byte("-- +migrations Up\nCREATE TABLE t(id int);\n-- +migrations Down\n")},
		"002_index.sql": {Data: []byte(noTransactionDirective + "-- +migrations Up\nCREATE INDEX CONCURRENTLY t_id ON t(id);\n-- +migrations Down\n")},
	}
	if _, err := bundleSQL(files, ""); !errors.Is(err, errNoTransactionInBundle) || !strings.Contains(err.Error(), "002_index.sql") {
		t.Fatal("a NoTransaction migration joined a transactional bundle", err)
	}
	transactional, concurrent := splitNoTransaction(t, files)
	sql, err := bundleSQL(transactional, "")
	if err != nil || !strings.Contains(sql, "CREATE TABLE t") || strings.Contains(sql, "CONCURRENTLY") {
		t.Fatal("the transactional part kept the NoTransaction migration", err)
	}
	if len(concurrent) != 1 || concurrent[0].Version() != 1 || concurrent[0].Name() != "002_index" ||
		concurrent[0].TransactionMode() != migrations.TransactionModeNone ||
		!strings.Contains(concurrent[0].UpSQL(), "CREATE INDEX CONCURRENTLY") || strings.Contains(concurrent[0].UpSQL(), noTransactionDirective) {
		t.Fatalf("the NoTransaction migration was not separated: %+v", concurrent)
	}
}

func TestCapabilityMigrationsSeparateConcurrentIndex(t *testing.T) {
	bundle, concurrent := capabilityMigrations(t, 327, "native_sso_login_capability")
	if bundle.TransactionMode() != migrations.TransactionModeDefault || strings.Contains(bundle.UpSQL(), "CONCURRENTLY") {
		t.Fatal("the capability bundle wraps a concurrent index in a transaction")
	}
	if len(concurrent) == 0 {
		t.Fatal("the capability store's NoTransaction migrations disappeared")
	}
}
