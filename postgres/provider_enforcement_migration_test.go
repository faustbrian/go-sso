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

func TestProviderEnforcementMigrationRejectsInvalidHistoryAndContext(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxUint64)} {
		if history, err := (ProviderEnforcementMigrationSource{Version: version}).Load(context.Background()); !errors.Is(err, sso.ErrInvalidInput) || history != nil {
			t.Fatal("invalid version returned enforcement history", version, err)
		}
	}
	source := ProviderEnforcementMigrationSource{Version: 327}
	if history, err := source.Load(nil); !errors.Is(err, sso.ErrInvalidInput) || history != nil {
		t.Fatal("nil context returned enforcement history", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(canceled); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancellation returned enforcement history", err)
	}
	expired, cancelDeadline := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancelDeadline()
	if history, err := source.Load(expired); !errors.Is(err, context.DeadlineExceeded) || history != nil {
		t.Fatal("expired deadline returned enforcement history", err)
	}
}

func TestProviderEnforcementMigrationReturnsCallerSelectedForwardOnlyHistory(t *testing.T) {
	for _, version := range []migrations.Version{1, 327, migrations.Version(math.MaxInt64)} {
		var source migrations.Source = ProviderEnforcementMigrationSource{Version: version}
		history, err := source.Load(context.Background())
		if err != nil || len(history) != 1 {
			t.Fatal("load one enforcement migration", version, err)
		}
		migration := history[0]
		if migration.Version() != version || migration.Name() != "sso_provider_enforcement_policies" {
			t.Fatal("enforcement migration changed its caller-selected history identity", migration.Version(), migration.Name())
		}
		if migration.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("enforcement migration does not retain its own transaction")
		}
		if migration.UpSQL() == "" || migration.DownSQL() != "" {
			t.Fatal("enforcement migration is not additive forward-only history")
		}
	}
}
