package postgres_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnforcementPolicyDomainsMigrationCallerOwnedHistory(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		if got, err := (ssopg.EnforcementPolicyDomainsMigrationSource{Version: version}).Load(t.Context()); !errors.Is(err, sso.ErrInvalidInput) || got != nil {
			t.Fatal("invalid version returned history", err)
		}
	}
	source := ssopg.EnforcementPolicyDomainsMigrationSource{Version: 329}
	//glippy:ignore nil-context -- verifies a nil context is refused before any history is returned
	if got, err := source.Load(nil); !errors.Is(err, sso.ErrInvalidInput) || got != nil {
		t.Fatal("nil context returned history", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(cancelled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled context returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 || history[0].Version() != 329 || history[0].DownSQL() != "" || history[0].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("caller-selected forward-only migration changed", err)
	}
	up := history[0].UpSQL()
	// A new table blocks no traffic; only its foreign key briefly locks the
	// policy table, so the statement must fail fast rather than queue.
	if !strings.HasPrefix(up, "SET LOCAL lock_timeout='5s';") || strings.Contains(up, "ALTER TABLE") || strings.Contains(up, "INSERT") || strings.Contains(up, "UPDATE") {
		t.Fatal("domain migration lost its lock bound or gained a rewrite or backfill")
	}
}
