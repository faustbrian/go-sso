package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

func TestProviderDeletionMigrationUsesTwoForwardOnlyTransactions(t *testing.T) {
	for _, source := range []ProviderDeletionMigrationSource{
		{}, {Version: 2, ValidationVersion: 2}, {Version: 2, ValidationVersion: 1},
		{Version: 1, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("invalid version pair returned a migration history", source, err)
		}
	}
	source := ProviderDeletionMigrationSource{Version: 820, ValidationVersion: 821}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled load returned a migration history", err)
	}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil context returned a migration history", err)
	}

	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("missing separate expansion and validation entries", err)
	}
	for i, step := range history {
		if step.Version() != source.Version+migrations.Version(i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
			t.Fatal("wrong bounded native history entry", i)
		}
	}
	if !strings.Contains(history[0].UpSQL(), "NOT VALID") || strings.Contains(history[0].UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT") {
		t.Fatal("provider validation was not kept out of the expansion transaction")
	}
}
