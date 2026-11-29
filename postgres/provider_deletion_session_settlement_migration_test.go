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

func TestProviderDeletionSessionSettlementMigrationSelectedStreams(t *testing.T) {
	for _, tc := range []struct {
		name     string
		source   ProviderDeletionSessionSettlementMigrationSource
		versions []migrations.Version
		names    []string
	}{
		{
			name:     "SP without optional IdP table",
			source:   ProviderDeletionSessionSettlementMigrationSource{Version: 901},
			versions: []migrations.Version{901},
			names:    []string{"sso_provider_deletion_session_settlement"},
		},
		{
			name:     "SP and IdP source retention",
			source:   ProviderDeletionSessionSettlementMigrationSource{Version: 901, SAMLIDPVersion: 902},
			versions: []migrations.Version{901, 902},
			names:    []string{"sso_provider_deletion_session_settlement", "sso_provider_deletion_session_idp_retention"},
		},
		{
			name:     "maximum base version",
			source:   ProviderDeletionSessionSettlementMigrationSource{Version: migrations.Version(math.MaxInt64)},
			versions: []migrations.Version{migrations.Version(math.MaxInt64)},
			names:    []string{"sso_provider_deletion_session_settlement"},
		},
		{
			name:     "maximum IdP version",
			source:   ProviderDeletionSessionSettlementMigrationSource{Version: migrations.Version(math.MaxInt64) - 1, SAMLIDPVersion: migrations.Version(math.MaxInt64)},
			versions: []migrations.Version{migrations.Version(math.MaxInt64) - 1, migrations.Version(math.MaxInt64)},
			names:    []string{"sso_provider_deletion_session_settlement", "sso_provider_deletion_session_idp_retention"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			history, err := tc.source.Load(t.Context())
			if err != nil || len(history) != len(tc.versions) {
				t.Fatalf("selected retention profile returned %d entries: %v", len(history), err)
			}
			for i, step := range history {
				if step.Version() != tc.versions[i] || step.Name() != tc.names[i] {
					t.Fatalf("entry %d has unexpected identity: %d %q", i, step.Version(), step.Name())
				}
				if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
					t.Fatalf("entry %d is not bounded transactional forward-only history", i)
				}
			}
			if strings.Contains(history[0].UpSQL(), "saml_idp_confirmations") {
				t.Fatal("base settlement installation requires the optional IdP table")
			}
			if len(history) == 2 && !strings.Contains(history[1].UpSQL(), "BEFORE DELETE ON sso_providers.saml_idp_confirmations") {
				t.Fatal("optional history does not retain original IdP source rows")
			}
		})
	}
}

func TestProviderDeletionSessionSettlementMigrationRejectsInvalidVersions(t *testing.T) {
	overflow := migrations.Version(math.MaxInt64) + 1
	for _, source := range []ProviderDeletionSessionSettlementMigrationSource{
		{},
		{SAMLIDPVersion: 902},
		{Version: 902, SAMLIDPVersion: 902},
		{Version: 902, SAMLIDPVersion: 901},
		{Version: overflow},
		{Version: 901, SAMLIDPVersion: overflow},
		{Version: overflow, SAMLIDPVersion: overflow + 1},
	} {
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("invalid source %+v returned history: %v", source, err)
		}
	}
}

func TestProviderDeletionSessionSettlementMigrationContext(t *testing.T) {
	for _, source := range []ProviderDeletionSessionSettlementMigrationSource{
		{Version: 901},
		{Version: 901, SAMLIDPVersion: 902},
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

func TestProviderDeletionSessionSettlementMigrationIncludesNativeRevocationLinks(t *testing.T) {
	history, err := (ProviderDeletionSessionSettlementMigrationSource{Version: 901}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("base settlement history unavailable", err)
	}
	sql := strings.Join(strings.Fields(history[0].UpSQL()), " ")
	for _, declaration := range []string{
		"CREATE TABLE sso_providers.provider_deletion_session_revocation_links (",
		"consumer_id text COLLATE \"C\" NOT NULL DEFAULT 'identity/session' CHECK(consumer_id='identity/session')",
		"issuance_command_id bytea NOT NULL CHECK(octet_length(issuance_command_id)=16 AND issuance_command_id<>decode(repeat('00',16),'hex'))",
		"revocation_command_id bytea NOT NULL CHECK(octet_length(revocation_command_id)=16 AND revocation_command_id<>decode(repeat('00',16),'hex'))",
		"PRIMARY KEY(cascade_id,generation,issuance_command_id)",
		"UNIQUE(revocation_command_id)",
		"CHECK(issuance_command_id<>revocation_command_id)",
		"FOREIGN KEY(cascade_id,generation,consumer_id) REFERENCES sso_providers.provider_deletion_consumers(cascade_id,generation,consumer_id)",
	} {
		if !strings.Contains(sql, declaration) {
			t.Fatalf("base history lacks native revocation linkage declaration: %s", declaration)
		}
	}
}
