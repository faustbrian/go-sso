package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionConsumerMigrationSource permits the admitted
// identity/session consumer to retain one generation-bound application proof.
// Apply both phases after ProviderDeletionAdmissionMigrationSource and before
// selecting the session receipt-application writer. Version and
// ValidationVersion are caller-allocated unused positive migration versions in
// ascending order within the ledger's signed 64-bit range.
//
// Version adds nullable proof columns and replaces only the original admission
// table's exact pending-only CHECK. Its replacement is enforced immediately
// without scanning existing rows; ValidationVersion scans it in a separate
// transaction. Metadata lock acquisition is bounded. No proof is backfilled,
// no session-owned table is referenced, and neither other consumers nor the
// aggregate can become terminal through this expansion.
//
// Code rollback retains committed application proofs and the frozen consumer
// identity. Existing pending-only readers remain conservative; old inserts
// remain pending with absent proof. There is no destructive down migration.
// The caller owns execution and must install the schema before dependent code.
type ProviderDeletionSessionConsumerMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionSessionConsumerMigrationSource{}

// Load returns separate forward-only expansion and validation phases without
// I/O. Invalid input or cancellation returns no partial history. An unexpected
// installed pending CHECK is an installation error, never silently replaced.
func (s ProviderDeletionSessionConsumerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "sso_provider_deletion_session_consumer", migrations.TransactionModeDefault, providerDeletionSessionConsumerSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "sso_provider_deletion_session_consumer_validate", migrations.TransactionModeDefault, providerDeletionSessionConsumerValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expansion, validation}, nil
}

// The original consumer row remains the closure authority. Retaining it and
// its one application proof prevents retries from replacing a released proof
// with pending state (LIFECYCLE_CASCADES: cascade generation and acknowledgements).
// The first ALTER holds the metadata lock through exact-check verification and
// replacement, so concurrent DDL cannot change the inspected admission contract.
const providerDeletionSessionConsumerSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_consumers
 ADD COLUMN applied_command_id bytea,
 ADD COLUMN session_ack_command_id bytea,
 ADD COLUMN session_ack_digest bytea,
 ADD COLUMN applied_at timestamptz;
DO $expand$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
   AND c.conname='provider_deletion_consumers_state_check'
   AND c.contype='c' AND c.convalidated AND NOT c.connoinherit
   AND c.conislocal AND c.coninhcount=0
   AND pg_catalog.pg_get_constraintdef(c.oid,false)='CHECK ((state = ''pending''::text))'
 ) THEN
  RAISE EXCEPTION 'provider deletion consumer admission constraint does not match'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_state_check';
 END IF;
END;
$expand$;
ALTER TABLE sso_providers.provider_deletion_consumers
 DROP CONSTRAINT provider_deletion_consumers_state_check,
 ADD CONSTRAINT provider_deletion_consumers_session_application_check CHECK (
  (state='pending' AND applied_command_id IS NULL AND session_ack_command_id IS NULL
   AND session_ack_digest IS NULL AND applied_at IS NULL)
  OR
  (consumer_id='identity/session' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND session_ack_command_id IS NOT NULL AND octet_length(session_ack_command_id)=16
   AND session_ack_command_id<>decode(repeat('00',16),'hex')
   AND applied_command_id<>session_ack_command_id
   AND session_ack_digest IS NOT NULL AND octet_length(session_ack_digest)=32
   AND session_ack_digest<>decode(repeat('00',32),'hex')
   AND applied_at IS NOT NULL AND isfinite(applied_at))
 ) NOT VALID;
CREATE FUNCTION sso_providers.keep_provider_deletion_session_consumer() RETURNS trigger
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
  OR OLD.consumer_id<>'identity/session' OR OLD.state<>'pending' OR NEW.state IS DISTINCT FROM 'applied' THEN
  RAISE EXCEPTION 'provider deletion consumer permits one exact session application'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER provider_deletion_consumers_session_application_guard
 BEFORE INSERT OR UPDATE OR DELETE ON sso_providers.provider_deletion_consumers FOR EACH ROW
 EXECUTE FUNCTION sso_providers.keep_provider_deletion_session_consumer();`

const providerDeletionSessionConsumerValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_consumers
 VALIDATE CONSTRAINT provider_deletion_consumers_session_application_check;`
