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

func TestProviderDeletionRoleProjectionMigrationIsExplicitForwardHistory(t *testing.T) {
	for _, source := range []ProviderDeletionRoleProjectionMigrationSource{
		{}, {Version: migrations.Version(math.MaxInt64) + 1},
	} {
		if steps, err := source.Load(t.Context()); steps != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("invalid version returned projection history", source, err)
		}
	}
	source := ProviderDeletionRoleProjectionMigrationSource{Version: 823}
	if steps, err := source.Load(nil); steps != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil context returned projection history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(ctx); steps != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled load returned projection history", err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 1 {
		t.Fatal("explicit projection migration unavailable", err)
	}
	step := steps[0]
	if step.Version() != source.Version || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
		t.Fatal("projection history must be bounded, transactional, and forward-only")
	}
}
