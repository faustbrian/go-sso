package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionCacheProgressMigrationSource installs retained progress
// for the admitted identity/session/valkey provider-deletion consumer. Apply
// after ProviderDeletionAdmissionMigrationSource and the base
// ProviderDeletionSessionSettlementMigrationSource, before selecting a native
// cache-progress writer. Version is a caller-allocated unused positive history
// version within the migration ledger's signed 64-bit range.
//
// The empty table retains exact cascade/generation scope, immutable projection
// and session-acknowledgement digests, and a monotonic native issuance cursor.
// An absent row represents revision zero, no cursor, zero invalidations and
// not exhausted. The first committed page is revision one; an empty page may
// persist only exhausted zero-count progress. This is not a command journal,
// consumer acknowledgement, session mutation or cache I/O authority.
//
// Installation creates only new schema objects. Foreign keys reference existing
// exact consumer and revocation-link keys without scanning their histories;
// metadata lock acquisition is bounded to five seconds. Nothing is backfilled
// or rewritten. Code rollback retains committed progress and the schema guards;
// no destructive down migration is offered. The caller owns execution and must
// install this schema before enabling dependent code.
type ProviderDeletionSessionCacheProgressMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = ProviderDeletionSessionCacheProgressMigrationSource{}

// Load returns one transactional forward-only history entry without I/O.
// Invalid input, nil context or cancellation returns no partial history.
// Existing schema objects are installation errors, never silently adopted.
func (s ProviderDeletionSessionCacheProgressMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "sso_provider_deletion_session_cache_progress", migrations.TransactionModeDefault, providerDeletionSessionCacheProgressSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

// Progress cannot move between admitted generations or reinterpret a projection
// after partial invalidation. The retained byte cursor follows the native link
// primary key, not base64 text ordering (LIFECYCLE_CASCADES: generation-bound
// consumer acknowledgements and the cookie-cache artifact's exact snapshot).
const providerDeletionSessionCacheProgressSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE sso_providers.provider_deletion_session_cache_progress (
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session/valkey' CHECK(consumer_id='identity/session/valkey'),
 projection_digest bytea NOT NULL CHECK(octet_length(projection_digest)=32 AND projection_digest<>decode(repeat('00',32),'hex')),
 session_ack_digest bytea NOT NULL CHECK(octet_length(session_ack_digest)=32 AND session_ack_digest<>decode(repeat('00',32),'hex')),
 revision bigint NOT NULL CHECK(revision>0),
 after_issuance bytea,
 invalidated_count bigint NOT NULL CHECK(invalidated_count>=0),
 exhausted boolean NOT NULL,
 last_command_id bytea NOT NULL CHECK(octet_length(last_command_id)=16 AND last_command_id<>decode(repeat('00',16),'hex')),
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation,consumer_id) REFERENCES sso_providers.provider_deletion_consumers(cascade_id,generation,consumer_id),
 FOREIGN KEY(cascade_id,generation,after_issuance) REFERENCES sso_providers.provider_deletion_session_revocation_links(cascade_id,generation,issuance_command_id),
 CHECK((after_issuance IS NULL AND invalidated_count=0 AND exhausted) OR
  (after_issuance IS NOT NULL AND octet_length(after_issuance)=16
   AND after_issuance<>decode(repeat('00',16),'hex') AND invalidated_count>0))
);
CREATE FUNCTION sso_providers.keep_provider_deletion_session_cache_progress() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'provider deletion session cache progress is retained'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_cache_progress_guard';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision IS DISTINCT FROM 1::bigint THEN
   RAISE EXCEPTION 'provider deletion session cache progress must start at revision one'
    USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_cache_progress_guard';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.exhausted OR
  (NEW.cascade_id,NEW.generation,NEW.consumer_id,NEW.projection_digest,NEW.session_ack_digest)
   IS DISTINCT FROM (OLD.cascade_id,OLD.generation,OLD.consumer_id,OLD.projection_digest,OLD.session_ack_digest)
  OR NEW.revision IS DISTINCT FROM OLD.revision+1
  OR NEW.last_command_id IS NOT DISTINCT FROM OLD.last_command_id THEN
  RAISE EXCEPTION 'provider deletion session cache progress requires an exact successor'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_cache_progress_guard';
 END IF;
 IF NEW.invalidated_count<OLD.invalidated_count THEN
  RAISE EXCEPTION 'provider deletion session cache invalidation count cannot decrease'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_cache_progress_guard';
 ELSIF NEW.invalidated_count=OLD.invalidated_count THEN
  IF NEW.after_issuance IS DISTINCT FROM OLD.after_issuance OR NEW.exhausted IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'unchanged provider deletion session cache progress must exhaust the same cursor'
    USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_cache_progress_guard';
  END IF;
 ELSIF NEW.after_issuance IS NULL OR
  (OLD.after_issuance IS NOT NULL AND NEW.after_issuance<=OLD.after_issuance) THEN
  RAISE EXCEPTION 'provider deletion session cache invalidation must advance the native issuance cursor'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_session_cache_progress_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER provider_deletion_session_cache_progress_guard
 BEFORE INSERT OR UPDATE OR DELETE ON sso_providers.provider_deletion_session_cache_progress FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_cache_progress();`
