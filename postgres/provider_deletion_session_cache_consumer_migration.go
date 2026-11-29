package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionCacheConsumerMigrationSource permits the admitted
// identity/session/valkey consumer to retain one signed cache acknowledgement.
// Apply both phases after ProviderDeletionSessionConsumerMigrationSource and
// ProviderDeletionSessionCacheProgressMigrationSource, before selecting the
// native cache receipt-application writer. Version and ValidationVersion are
// caller-allocated unused positive history versions in ascending order within
// the migration ledger's signed 64-bit range.
//
// Version adds a nullable acknowledgement and key version and expands the consumer
// guard without changing the original session proof or pending-only admission.
// The replacement CHECK is immediately enforced without scanning history;
// ValidationVersion validates existing rows in a separate transaction. Metadata
// lock acquisition is bounded. No proof is backfilled, no other consumer can
// become terminal, and no cascade, session or cache-progress state is changed.
//
// Code rollback retains committed proofs and consumer identities. Old pending
// inserts remain valid, and no destructive down migration is offered. The
// caller owns execution and must install the schema before dependent code.
type ProviderDeletionSessionCacheConsumerMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionSessionCacheConsumerMigrationSource{}

// Load returns separate transactional forward-only expansion and validation
// phases without I/O. Invalid input or cancellation returns no partial history.
// Missing or mismatched predecessor guard metadata is an installation error.
func (s ProviderDeletionSessionCacheConsumerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "sso_provider_deletion_session_cache_consumer", migrations.TransactionModeDefault, providerDeletionSessionCacheConsumerSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "sso_provider_deletion_session_cache_consumer_validate", migrations.TransactionModeDefault, providerDeletionSessionCacheConsumerValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expansion, validation}, nil
}

// The original consumer row remains the closure authority. The existing trigger
// is replaced in place, preserving pending-only admission and one retained
// application per identity (LIFECYCLE_CASCADES: generation acknowledgements).
// The 375-byte bound is the native signed cache acknowledgement codec's maximum;
// signature and canonical binding validation remain the application owner's job.
// The first ALTER retains the metadata lock while predecessor guard metadata is
// checked and replaced, preventing concurrent DDL from changing that contract.
const providerDeletionSessionCacheConsumerSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_consumers
 ADD COLUMN cache_acknowledgement bytea,
 ADD COLUMN cache_ack_key_version bigint;
DO $expand$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
   AND c.conname='provider_deletion_consumers_session_application_check'
   AND c.contype='c' AND c.convalidated AND NOT c.connoinherit
   AND c.conislocal AND c.coninhcount=0
 ) THEN
  RAISE EXCEPTION 'provider deletion session consumer constraint does not match'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_check';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
  JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE t.tgrelid='sso_providers.provider_deletion_consumers'::regclass
   AND t.tgname='provider_deletion_consumers_session_application_guard'
   AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=31
   AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgattr=''::int2vector
   AND t.tgqual IS NULL AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
   AND n.nspname='sso_providers' AND p.proname='keep_provider_deletion_session_consumer'
   AND p.prorettype='trigger'::regtype AND p.pronargs=0 AND p.prokind='f'
   AND l.lanname='plpgsql' AND NOT p.prosecdef AND NOT p.proisstrict
   AND NOT p.proleakproof AND p.provolatile='v' AND p.proparallel='u'
   AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
 ) THEN
  RAISE EXCEPTION 'provider deletion session consumer trigger does not match'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
 END IF;
END;
$expand$;
ALTER TABLE sso_providers.provider_deletion_consumers
 DROP CONSTRAINT provider_deletion_consumers_session_application_check,
 ADD CONSTRAINT provider_deletion_consumers_session_cache_application_check CHECK (
  (state='pending' AND applied_command_id IS NULL AND session_ack_command_id IS NULL
   AND session_ack_digest IS NULL AND applied_at IS NULL
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL)
  OR
  (consumer_id='identity/session' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND session_ack_command_id IS NOT NULL AND octet_length(session_ack_command_id)=16
   AND session_ack_command_id<>decode(repeat('00',16),'hex')
   AND applied_command_id<>session_ack_command_id
   AND session_ack_digest IS NOT NULL AND octet_length(session_ack_digest)=32
   AND session_ack_digest<>decode(repeat('00',32),'hex')
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL)
  OR
  (consumer_id='identity/session/valkey' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND cache_acknowledgement IS NOT NULL AND octet_length(cache_acknowledgement) BETWEEN 1 AND 375
   AND cache_ack_key_version IS NOT NULL AND cache_ack_key_version BETWEEN 1 AND 4294967295)
 ) NOT VALID;
CREATE OR REPLACE FUNCTION sso_providers.keep_provider_deletion_session_consumer() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'provider deletion consumer identity and proof are retained'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state IS DISTINCT FROM 'pending' THEN
   RAISE EXCEPTION 'provider deletion consumer must be admitted pending'
    USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.cascade_id,NEW.generation,NEW.consumer_id,NEW.contract_version,NEW.contract_fingerprint)
  IS DISTINCT FROM (OLD.cascade_id,OLD.generation,OLD.consumer_id,OLD.contract_version,OLD.contract_fingerprint)
  OR OLD.consumer_id NOT IN ('identity/session','identity/session/valkey')
  OR OLD.state<>'pending' OR NEW.state IS DISTINCT FROM 'applied' THEN
  RAISE EXCEPTION 'provider deletion consumer permits one exact session or cache application'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
 END IF;
 RETURN NEW;
END;
$guard$;`

const providerDeletionSessionCacheConsumerValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_consumers
 VALIDATE CONSTRAINT provider_deletion_consumers_session_cache_application_check;`
