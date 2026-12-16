//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// integrationDatabases maps the name of each test that created a database to
// its URL, so the test's subtests share it. The map is guarded by
// integrationDatabasesMu.
var (
	integrationDatabasesMu sync.Mutex
	integrationDatabases   = map[string]string{}
)

// fixtureRoles are the cluster-wide roles that the migrations these tests
// install create: the go-audit reader, writer and retention roles.
var fixtureRoles = []string{"audit_reader", "audit_retention", "audit_writer"}

// IntegrationDSN returns the URL of an empty database created for the calling
// test on the golib PostgreSQL fixture that TEST_DATABASE_URL names. A test
// whose ancestor already called it receives that ancestor's database instead.
// When the creating test ends, the database is dropped WITH (FORCE), and so is
// each role in fixtureRoles that did not exist before the test, because the
// audit migrations create those cluster-wide roles and the next test's
// migrations create them again. No other role is touched. Tests using it must
// therefore not run in parallel. A missing, unparsable or
// non-loopback TEST_DATABASE_URL fails the test; there is no fallback.
func IntegrationDSN(t testing.TB) string {
	t.Helper()
	owner := t.Name()
	integrationDatabasesMu.Lock()
	for name := owner; ; {
		if dsn, exists := integrationDatabases[name]; exists {
			integrationDatabasesMu.Unlock()
			return dsn
		}
		index := strings.LastIndex(name, "/")
		if index < 0 {
			break
		}
		name = name[:index]
	}
	integrationDatabasesMu.Unlock()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Fatal("TEST_DATABASE_URL must name a task-owned loopback PostgreSQL fixture")
	}
	config, err := pgx.ParseConfig(base)
	location, parseErr := url.Parse(base)
	if err != nil || parseErr != nil || config.Host != "127.0.0.1" {
		t.Fatal("TEST_DATABASE_URL must be a URL naming a loopback PostgreSQL fixture")
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(owner))
	// 5 + 16 + 1 + 16 bytes stays well inside PostgreSQL's 63-byte limit.
	name := "test_" + hex.EncodeToString(digest[:8]) + "_" + hex.EncodeToString(random)
	identifier := pgx.Identifier{name}.Sanitize()
	administer := func(statements func(context.Context, *pgx.Conn) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.ConnectConfig(ctx, config.Copy())
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(context.Background()) }()
		return statements(ctx, conn)
	}
	roles := func(ctx context.Context, conn *pgx.Conn) (map[string]bool, error) {
		rows, err := conn.Query(ctx, "SELECT rolname FROM pg_roles")
		if err != nil {
			return nil, err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		set := make(map[string]bool, len(names))
		for _, name := range names {
			set[name] = true
		}
		return set, err
	}
	var existing map[string]bool
	if err := administer(func(ctx context.Context, conn *pgx.Conn) error {
		var err error
		if existing, err = roles(ctx, conn); err != nil {
			return err
		}
		_, err = conn.Exec(ctx, "CREATE DATABASE "+identifier)
		return err
	}); err != nil {
		t.Fatal("create the test database:", err)
	}
	location.Path = "/" + name
	dsn := location.String()
	integrationDatabasesMu.Lock()
	integrationDatabases[owner] = dsn
	integrationDatabasesMu.Unlock()
	t.Cleanup(func() {
		integrationDatabasesMu.Lock()
		delete(integrationDatabases, owner)
		integrationDatabasesMu.Unlock()
		if err := administer(func(ctx context.Context, conn *pgx.Conn) error {
			if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+identifier+" WITH (FORCE)"); err != nil {
				return err
			}
			current, err := roles(ctx, conn)
			if err != nil {
				return err
			}
			for _, role := range fixtureRoles {
				if current[role] && !existing[role] {
					if _, err := conn.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize()); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			t.Error("drop the test database and its roles:", err)
		}
	})
	return dsn
}
