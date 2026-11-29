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

func TestProviderDeletionSessionInventoryMigrationSelectedStreams(t *testing.T) {
	spSQL := "CREATE INDEX CONCURRENTLY login_transactions_deletion_inventory_idx ON sso_providers.login_transactions (provider_id, tenant_id, organization_id, start_command_id);"
	idpSQL := "CREATE INDEX CONCURRENTLY saml_idp_confirmations_deletion_inventory_idx ON sso_providers.saml_idp_confirmations (provider_id, tenant_id, organization_id, confirmation_id);"
	for _, tc := range []struct {
		name     string
		source   ProviderDeletionSessionInventoryMigrationSource
		versions []migrations.Version
		names    []string
		sql      []string
	}{
		{
			name:     "both streams",
			source:   ProviderDeletionSessionInventoryMigrationSource{SPVersion: 701, SAMLIDPVersion: 702},
			versions: []migrations.Version{701, 702},
			names:    []string{"sso_login_transactions_deletion_inventory", "sso_saml_idp_confirmations_deletion_inventory"},
			sql:      []string{spSQL, idpSQL},
		},
		{
			name:     "SP without optional IdP table",
			source:   ProviderDeletionSessionInventoryMigrationSource{SPVersion: 701},
			versions: []migrations.Version{701},
			names:    []string{"sso_login_transactions_deletion_inventory"},
			sql:      []string{spSQL},
		},
		{
			name:     "IdP independently after its table",
			source:   ProviderDeletionSessionInventoryMigrationSource{SAMLIDPVersion: 1},
			versions: []migrations.Version{1},
			names:    []string{"sso_saml_idp_confirmations_deletion_inventory"},
			sql:      []string{idpSQL},
		},
		{
			name:     "maximum SP version",
			source:   ProviderDeletionSessionInventoryMigrationSource{SPVersion: migrations.Version(math.MaxInt64)},
			versions: []migrations.Version{migrations.Version(math.MaxInt64)},
			names:    []string{"sso_login_transactions_deletion_inventory"},
			sql:      []string{spSQL},
		},
		{
			name:     "maximum IdP version",
			source:   ProviderDeletionSessionInventoryMigrationSource{SPVersion: migrations.Version(math.MaxInt64) - 1, SAMLIDPVersion: migrations.Version(math.MaxInt64)},
			versions: []migrations.Version{migrations.Version(math.MaxInt64) - 1, migrations.Version(math.MaxInt64)},
			names:    []string{"sso_login_transactions_deletion_inventory", "sso_saml_idp_confirmations_deletion_inventory"},
			sql:      []string{spSQL, idpSQL},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			history, err := tc.source.Load(t.Context())
			if err != nil || len(history) != len(tc.versions) {
				t.Fatalf("selected streams returned %d entries: %v", len(history), err)
			}
			for i, step := range history {
				if step.Version() != tc.versions[i] || step.Name() != tc.names[i] {
					t.Fatalf("entry %d has unexpected identity: %d %q", i, step.Version(), step.Name())
				}
				if step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
					t.Fatalf("entry %d is not a nontransactional forward-only build", i)
				}
				if got := strings.Join(strings.Fields(step.UpSQL()), " "); got != tc.sql[i] {
					t.Fatalf("entry %d does not contain exactly its full-stream concurrent index: %s", i, got)
				}
			}
		})
	}
}

func TestProviderDeletionSessionInventoryMigrationRejectsInvalidVersions(t *testing.T) {
	overflow := migrations.Version(math.MaxInt64) + 1
	for _, source := range []ProviderDeletionSessionInventoryMigrationSource{
		{},
		{SPVersion: 2, SAMLIDPVersion: 2},
		{SPVersion: 2, SAMLIDPVersion: 1},
		{SPVersion: overflow},
		{SAMLIDPVersion: overflow},
		{SPVersion: 1, SAMLIDPVersion: overflow},
		{SPVersion: overflow, SAMLIDPVersion: overflow + 1},
	} {
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("invalid source %+v returned history: %v", source, err)
		}
	}
}

func TestProviderDeletionSessionInventoryMigrationContext(t *testing.T) {
	for _, source := range []ProviderDeletionSessionInventoryMigrationSource{
		{SPVersion: 701},
		{SAMLIDPVersion: 702},
		{SPVersion: 701, SAMLIDPVersion: 702},
	} {
		if history, err := source.Load(nil); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("nil context returned history", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled context returned history", err)
		}
	}
}
