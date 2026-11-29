package postgres_test

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestRequiredEnforcementMigrationCallerOwnedHistory(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		if got, err := (ssopg.RequiredEnforcementMigrationSource{Version: version}).Load(t.Context()); !errors.Is(err, sso.ErrInvalidInput) || got != nil {
			t.Fatal("invalid version returned history", err)
		}
	}
	source := ssopg.RequiredEnforcementMigrationSource{Version: 328}
	if got, err := source.Load(nil); !errors.Is(err, sso.ErrInvalidInput) || got != nil {
		t.Fatal("nil context returned history", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(cancelled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled context returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 || history[0].Version() != 328 || history[0].DownSQL() != "" || history[0].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("caller-selected forward-only migration changed", err)
	}
}
