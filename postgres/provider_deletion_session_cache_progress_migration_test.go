package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

func TestProviderDeletionSessionCacheProgressMigrationUsesAllocatedForwardVersion(t *testing.T) {
	for _, version := range []migrations.Version{1, 1001, migrations.Version(math.MaxInt64)} {
		source := ProviderDeletionSessionCacheProgressMigrationSource{Version: version}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatalf("version %d returned %d entries: %v", version, len(history), err)
		}
		step := history[0]
		if step.Version() != version || step.Name() != "sso_provider_deletion_session_cache_progress" {
			t.Fatalf("migration identity = %d %q, want %d cache progress", step.Version(), step.Name(), version)
		}
		if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("cache progress migration must be transactional and forward-only")
		}
		if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
			t.Fatal("cache progress migration does not bound metadata lock acquisition")
		}
	}
}

func TestProviderDeletionSessionCacheProgressMigrationRejectsInvalidVersions(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxUint64)} {
		source := ProviderDeletionSessionCacheProgressMigrationSource{Version: version}
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("invalid version %d returned history: %v", version, err)
		}
	}
}

func TestProviderDeletionSessionCacheProgressMigrationContext(t *testing.T) {
	source := ProviderDeletionSessionCacheProgressMigrationSource{Version: 1001}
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
