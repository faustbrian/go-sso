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

func TestProviderDeletionSessionSourceManifestMigrationVersion(t *testing.T) {
	for _, version := range []migrations.Version{1, 1001, migrations.Version(math.MaxInt64)} {
		history, err := (ProviderDeletionSessionSourceManifestMigrationSource{Version: version}).Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatalf("version %d returned %d entries: %v", version, len(history), err)
		}
		step := history[0]
		if step.Version() != version || step.Name() != "sso_provider_deletion_session_source_manifest" {
			t.Fatalf("unexpected migration identity: %d %q", step.Version(), step.Name())
		}
		if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("manifest history is not transactional and forward-only")
		}
		if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
			t.Fatal("manifest installation does not bound metadata lock acquisition")
		}
	}
}

func TestProviderDeletionSessionSourceManifestMigrationRejectsInvalidVersions(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxUint64)} {
		history, err := (ProviderDeletionSessionSourceManifestMigrationSource{Version: version}).Load(t.Context())
		if history != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("invalid version %d returned history: %v", version, err)
		}
	}
}

func TestProviderDeletionSessionSourceManifestMigrationContext(t *testing.T) {
	source := ProviderDeletionSessionSourceManifestMigrationSource{Version: 1001}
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

func TestProviderDeletionSessionSourceManifestMigrationSQLContract(t *testing.T) {
	history, err := (ProviderDeletionSessionSourceManifestMigrationSource{Version: 1001}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("manifest history unavailable", err)
	}
	sql := strings.Join(strings.Fields(history[0].UpSQL()), " ")
	for _, declaration := range []string{
		"CREATE TABLE sso_providers.provider_deletion_session_source_manifests (",
		"cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex'))",
		"generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615)",
		"consumer_id text COLLATE \"C\" NOT NULL DEFAULT 'identity/session' CHECK(consumer_id='identity/session')",
		"profile_version smallint NOT NULL CHECK(profile_version=1)",
		"protocol text COLLATE \"C\" NOT NULL",
		"required_streams smallint NOT NULL",
		"PRIMARY KEY(cascade_id,generation)",
		"FOREIGN KEY(cascade_id,generation,consumer_id) REFERENCES sso_providers.provider_deletion_consumers(cascade_id,generation,consumer_id)",
		"CHECK((protocol IN ('oidc','oauth2') AND required_streams=1) OR (protocol='saml' AND required_streams=3))",
		"CREATE FUNCTION sso_providers.keep_provider_deletion_session_source_manifest() RETURNS trigger",
		"LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog",
		"USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_source_manifest_guard'",
		"CREATE TRIGGER provider_deletion_session_source_manifest_guard BEFORE UPDATE OR DELETE ON sso_providers.provider_deletion_session_source_manifests FOR EACH ROW EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_source_manifest()",
	} {
		if !strings.Contains(sql, declaration) {
			t.Fatalf("manifest history lacks frozen source declaration: %s", declaration)
		}
	}
	for _, forbidden := range []string{
		"INSERT INTO", "UPDATE sso_providers", "DELETE FROM", "ALTER TABLE", "DROP ",
		"IF NOT EXISTS", "ON CONFLICT", "login_transactions", "saml_idp_confirmations",
		"DEFAULT 1", "DEFAULT 3", "DEFAULT 'oidc'", "DEFAULT 'oauth2'", "DEFAULT 'saml'",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("manifest installation includes backfill, legacy defaults, or unrelated schema dependency: %s", forbidden)
		}
	}
}
