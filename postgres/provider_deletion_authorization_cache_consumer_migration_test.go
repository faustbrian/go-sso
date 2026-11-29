package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

func TestProviderDeletionAuthorizationCacheConsumerMigrationAllocatedPhases(t *testing.T) {
	for _, source := range []ProviderDeletionAuthorizationCacheConsumerMigrationSource{
		{Version: 1, ValidationVersion: 2},
		{Version: migrations.Version(math.MaxInt64) - 1, ValidationVersion: migrations.Version(math.MaxInt64)},
	} {
		history, err := source.Load(t.Context())
		if err != nil || len(history) != 2 {
			t.Fatalf("source %+v returned %d phases: %v", source, len(history), err)
		}
		for i, want := range []struct {
			version migrations.Version
			name    string
		}{
			{source.Version, "sso_provider_deletion_authorization_cache_consumer"},
			{source.ValidationVersion, "sso_provider_deletion_authorization_cache_consumer_validate"},
		} {
			if history[i].Version() != want.version || history[i].Name() != want.name || history[i].TransactionMode() != migrations.TransactionModeDefault || history[i].DownSQL() != "" || history[i].UpSQL() == "" {
				t.Fatalf("phase %d changed its allocated transactional forward-only identity", i)
			}
		}
		again, err := source.Load(t.Context())
		if err != nil || len(again) != len(history) || again[0] != history[0] || again[1] != history[1] {
			t.Fatal("migration history is not deterministic", err)
		}
		history[0] = migrations.Migration{}
		unchanged, err := source.Load(t.Context())
		if err != nil || len(unchanged) != len(again) || unchanged[0] != again[0] {
			t.Fatal("returned history aliases the source", err)
		}
	}
}

func TestProviderDeletionAuthorizationCacheConsumerMigrationInputAndContext(t *testing.T) {
	for _, source := range []ProviderDeletionAuthorizationCacheConsumerMigrationSource{
		{}, {Version: 1}, {ValidationVersion: 2},
		{Version: 2, ValidationVersion: 2}, {Version: 2, ValidationVersion: 1},
		{Version: 1, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("invalid source %+v returned history: %v", source, err)
		}
	}
	source := ProviderDeletionAuthorizationCacheConsumerMigrationSource{Version: 1001, ValidationVersion: 1002}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil context returned history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context returned history", err)
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired context returned history", err)
	}
}
