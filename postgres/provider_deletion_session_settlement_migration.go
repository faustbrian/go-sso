package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionSettlementMigrationSource installs durable progress
// for the native provider-deletion identity/session consumer. Apply Version
// after ProviderDeletionAdmissionMigrationSource and
// LoginTransactionMigrationSource. A nonzero SAMLIDPVersion must be greater
// than Version and applied after SAMLIDPConfirmationMigrationSource; zero
// leaves that optional table untouched. Both are caller-selected unused
// positive history versions within the migration ledger's signed 64-bit range.
//
// Installation creates empty progress and native revocation-link tables and
// retains original source scope and issuance keys. An absent progress row means
// revision zero, an empty cursor, zero settled sources and not exhausted; no
// starting rows or historical links are backfilled. These tables establish
// neither a second command journal nor a consumer acknowledgement or closure.
// Existing inventory indexes are reused by settlement, not rebuilt here.
//
// The optional settlement profile prohibits source deletion until a later
// canonical retention/acknowledgement owner explicitly permits it. SP terminal
// envelope erasure and completion updates remain compatible; the optional IdP
// entry preserves its existing shape guard and adds only deletion retention.
// Installation performs bounded-lock transactional metadata changes without
// scanning or rewriting existing sources. Code rollback retains this schema
// and its source fences; no destructive down migration is provided.
type ProviderDeletionSessionSettlementMigrationSource struct {
	Version        migrations.Version
	SAMLIDPVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionSessionSettlementMigrationSource{}

// Load returns the base history and optional IdP retention entry without I/O.
// Invalid input, nil context or cancellation returns no partial history. The
// caller owns migration execution and transaction lifetime; existing schema
// objects are installation errors, never silently adopted or replaced.
func (s ProviderDeletionSessionSettlementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) || s.SAMLIDPVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if s.SAMLIDPVersion != 0 && s.SAMLIDPVersion <= s.Version {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	history := make([]migrations.Migration, 0, 2)
	for _, entry := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "sso_provider_deletion_session_settlement", providerDeletionSessionSettlementSQL},
		{s.SAMLIDPVersion, "sso_provider_deletion_session_idp_retention", providerDeletionSessionIDPRetentionSQL},
	} {
		if entry.version == 0 {
			continue
		}
		migration, err := migrations.NewMigration(entry.version, entry.name, migrations.TransactionModeDefault, entry.sql, "")
		if err != nil {
			return nil, sso.ErrUnavailable
		}
		history = append(history, migration)
	}
	return history, nil
}

// Source retention prevents an already-settled range from losing or moving
// original issuance evidence. UPDATE OF excludes independent terminal custody
// updates. The link is only a correlation to the existing native revocation
// command: its owner must commit both atomically, without a second result row.
const providerDeletionSessionSettlementSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE sso_providers.provider_deletion_session_progress (
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session' CHECK(consumer_id='identity/session'),
 stream smallint NOT NULL CHECK(stream IN (1,2)),
 revision bigint NOT NULL CHECK(revision>0),
 after_source text COLLATE "C" NOT NULL,
 settled_count bigint NOT NULL CHECK(settled_count>=0),
 exhausted boolean NOT NULL,
 last_command_id bytea NOT NULL CHECK(octet_length(last_command_id)=16 AND last_command_id<>decode(repeat('00',16),'hex')),
 PRIMARY KEY(cascade_id,generation,stream),
 FOREIGN KEY(cascade_id,generation,consumer_id) REFERENCES sso_providers.provider_deletion_consumers(cascade_id,generation,consumer_id),
 CHECK((after_source='' AND exhausted AND settled_count=0) OR
  (octet_length(after_source)=22 AND after_source ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND after_source<>'AAAAAAAAAAAAAAAAAAAAAA'))
);
CREATE TABLE sso_providers.provider_deletion_session_revocation_links (
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session' CHECK(consumer_id='identity/session'),
 issuance_command_id bytea NOT NULL CHECK(octet_length(issuance_command_id)=16 AND issuance_command_id<>decode(repeat('00',16),'hex')),
 revocation_command_id bytea NOT NULL CHECK(octet_length(revocation_command_id)=16 AND revocation_command_id<>decode(repeat('00',16),'hex')),
 PRIMARY KEY(cascade_id,generation,issuance_command_id),
 UNIQUE(revocation_command_id),
 CHECK(issuance_command_id<>revocation_command_id),
 FOREIGN KEY(cascade_id,generation,consumer_id) REFERENCES sso_providers.provider_deletion_consumers(cascade_id,generation,consumer_id)
);
CREATE FUNCTION sso_providers.keep_provider_deletion_session_revocation_link() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'provider deletion session revocation links are immutable'
  USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_revocation_link_guard';
END;
$guard$;
CREATE TRIGGER provider_deletion_session_revocation_link_guard
 BEFORE UPDATE OR DELETE ON sso_providers.provider_deletion_session_revocation_links FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_revocation_link();
CREATE FUNCTION sso_providers.keep_provider_deletion_session_sp_source() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'provider deletion session source is retained'
   USING ERRCODE='23514', CONSTRAINT='login_transactions_deletion_session_source_guard';
 END IF;
 IF (NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.start_command_id,NEW.callback_command_id,NEW.protocol)
  IS DISTINCT FROM (OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.start_command_id,OLD.callback_command_id,OLD.protocol) THEN
  RAISE EXCEPTION 'provider deletion session source keys are immutable'
   USING ERRCODE='23514', CONSTRAINT='login_transactions_deletion_session_source_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER login_transactions_deletion_session_source_guard
 BEFORE UPDATE OF tenant_id,organization_id,provider_id,start_command_id,callback_command_id,protocol OR DELETE
 ON sso_providers.login_transactions FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_sp_source();`

const providerDeletionSessionIDPRetentionSQL = `SET LOCAL lock_timeout='5s';
CREATE FUNCTION sso_providers.keep_provider_deletion_session_idp_source() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'provider deletion session source is retained'
  USING ERRCODE='23514', CONSTRAINT='saml_idp_confirmations_deletion_session_source_guard';
END;
$guard$;
CREATE TRIGGER saml_idp_confirmations_deletion_session_source_guard
 BEFORE DELETE ON sso_providers.saml_idp_confirmations FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_idp_source();`
