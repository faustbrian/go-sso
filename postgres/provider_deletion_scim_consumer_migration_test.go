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

func TestProviderDeletionSCIMConsumerMigrationUsesAllocatedForwardPhases(t *testing.T) {
	for _, source := range []ProviderDeletionSCIMConsumerMigrationSource{
		{Version: 1, ValidationVersion: 2},
		{Version: 1001, ValidationVersion: 2003},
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
			{source.Version, "sso_provider_deletion_scim_consumer"},
			{source.ValidationVersion, "sso_provider_deletion_scim_consumer_validate"},
		} {
			step := history[i]
			if step.Version() != want.version || step.Name() != want.name {
				t.Fatalf("phase %d identity = %d %q, want %d %q", i, step.Version(), step.Name(), want.version, want.name)
			}
			if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
				t.Fatalf("phase %d must be transactional and forward-only", i)
			}
			if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
				t.Fatalf("phase %d does not bound metadata lock acquisition", i)
			}
		}
		expansion := history[0].UpSQL()
		if !strings.Contains(expansion, "NOT VALID") || strings.Contains(expansion, "VALIDATE CONSTRAINT") {
			t.Fatal("expansion performs validation instead of deferring its table scan")
		}
		if strings.Contains(expansion, "DROP CONSTRAINT") {
			t.Fatal("expansion removes the validated guard required by older authorization writers")
		}
		validation := strings.Join(strings.Fields(history[1].UpSQL()), " ")
		wantValidation := "SET LOCAL lock_timeout='5s'; ALTER TABLE sso_providers.provider_deletion_consumers VALIDATE CONSTRAINT provider_deletion_consumers_scim_application_check; ALTER TABLE sso_providers.provider_deletion_consumers DROP CONSTRAINT provider_deletion_consumers_authorization_application_check; ALTER TABLE sso_providers.provider_deletion_consumers RENAME CONSTRAINT provider_deletion_consumers_scim_application_check TO provider_deletion_consumers_authorization_application_check;"
		if validation != wantValidation {
			t.Fatalf("validation must atomically retain the validated authorization guard name: %s", validation)
		}
	}
}

func TestProviderDeletionSCIMConsumerMigrationRejectsInvalidVersions(t *testing.T) {
	for _, source := range []ProviderDeletionSCIMConsumerMigrationSource{
		{}, {Version: 1}, {ValidationVersion: 2},
		{Version: 2, ValidationVersion: 2}, {Version: 2, ValidationVersion: 1},
		{Version: 1, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
		{Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("invalid source %+v returned history: %v", source, err)
		}
	}
}

func TestProviderDeletionSCIMConsumerMigrationContext(t *testing.T) {
	source := ProviderDeletionSCIMConsumerMigrationSource{Version: 1001, ValidationVersion: 1002}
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
