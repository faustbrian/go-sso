package postgres

import (
	"context"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestProviderOIDCLocalDispositionMigrationRejectsInvalidHistoryAndCancellation(t *testing.T) {
	for _, source := range []ProviderOIDCLocalDispositionMigrationSource{
		{}, {Version: 1}, {Version: 2, ValidationVersion: 1},
		{Version: 1, ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid local-disposition migration history was accepted")
		}
	}
	source := ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001}
	//glippy:ignore nil-context -- intentionally verifies invalid input is rejected before loading migration history.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); err != context.Canceled || history != nil {
		t.Fatal("cancelled migration returned partial disposition history", err)
	}
}
