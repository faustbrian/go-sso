package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSCIMOrganizationConsumerMigrationSource permits the distinct
// scim/organization consumer row to retain a signed acknowledgement in the
// existing per-row SCIM proof fields. Apply both phases after the completed
// ProviderDeletionSCIMConsumerMigrationSource, then enable its application owner.
// Version and ValidationVersion are unused, ascending, positive history versions
// within the migration ledger's signed 64-bit range.
//
// Version installs a wider NOT VALID shadow CHECK while retaining the validated
// canonical CHECK used by older writers. It verifies predecessor metadata and
// expands the original guard in place, preserving its ownership, pending-only
// admission and once-only application. ValidationVersion separately validates
// the shadow before atomically replacing the canonical CHECK under its old name.
// Both phases bound metadata lock acquisition; no columns, tables or historical
// proofs are added or backfilled. Reverting code retains application proofs, and
// no destructive down migration is provided. The application owner verifies the
// signed ConsumerID, key version and exhausted work; this schema performs no work
// or signature verification and cannot substitute one consumer's row for another.
type ProviderDeletionSCIMOrganizationConsumerMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionSCIMOrganizationConsumerMigrationSource{}

// Load returns detached, transactional expansion and validation phases without
// I/O. Invalid input or cancellation returns no partial migration history.
func (s ProviderDeletionSCIMOrganizationConsumerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "sso_provider_deletion_scim_organization_consumer", migrations.TransactionModeDefault, providerDeletionSCIMOrganizationConsumerSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "sso_provider_deletion_scim_organization_consumer_validate", migrations.TransactionModeDefault, providerDeletionSCIMOrganizationConsumerValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expansion, validation}, nil
}

// The explicit CHECK preserves every predecessor proof contradiction and only
// widens the SCIM branch's consumer identity. The 375-byte signed wire bound is
// shared by the existing SCIM acknowledgement contract, not a new proof format.
// The initial NOT VALID addition holds a short metadata lock through predecessor
// inspection and the in-place guard expansion, without scanning historical rows.
const providerDeletionSCIMOrganizationConsumerSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_consumers
 ADD CONSTRAINT provider_deletion_consumers_scim_organization_application_check CHECK (
  (state='pending' AND applied_command_id IS NULL AND session_ack_command_id IS NULL
   AND session_ack_digest IS NULL AND applied_at IS NULL
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL
   AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
   AND organization_acknowledgement IS NULL AND organization_ack_key_version IS NULL
   AND organization_ack_batch_command_id IS NULL
   AND authorization_acknowledgement IS NULL AND authorization_ack_key_version IS NULL
   AND authorization_ack_batch_command_id IS NULL
   AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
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
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL
   AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
   AND organization_acknowledgement IS NULL AND organization_ack_key_version IS NULL
   AND organization_ack_batch_command_id IS NULL
   AND authorization_acknowledgement IS NULL AND authorization_ack_key_version IS NULL
   AND authorization_ack_batch_command_id IS NULL
   AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
  OR
  (consumer_id='identity/session/valkey' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND cache_acknowledgement IS NOT NULL AND octet_length(cache_acknowledgement) BETWEEN 1 AND 375
   AND cache_ack_key_version IS NOT NULL AND cache_ack_key_version BETWEEN 1 AND 4294967295
   AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
   AND organization_acknowledgement IS NULL AND organization_ack_key_version IS NULL
   AND organization_ack_batch_command_id IS NULL
   AND authorization_acknowledgement IS NULL AND authorization_ack_key_version IS NULL
   AND authorization_ack_batch_command_id IS NULL
   AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
  OR
  (consumer_id='audit' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND audit_ack_command_id IS NOT NULL AND octet_length(audit_ack_command_id)=16
   AND audit_ack_command_id<>decode(repeat('00',16),'hex')
   AND applied_command_id<>audit_ack_command_id
   AND audit_ack_digest IS NOT NULL AND octet_length(audit_ack_digest)=32
   AND audit_ack_digest<>decode(repeat('00',32),'hex')
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL
   AND organization_acknowledgement IS NULL AND organization_ack_key_version IS NULL
   AND organization_ack_batch_command_id IS NULL
   AND authorization_acknowledgement IS NULL AND authorization_ack_key_version IS NULL
   AND authorization_ack_batch_command_id IS NULL
   AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
  OR
  (consumer_id='organization' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND organization_ack_batch_command_id IS NOT NULL AND octet_length(organization_ack_batch_command_id)=16
   AND organization_ack_batch_command_id<>decode(repeat('00',16),'hex')
   AND applied_command_id<>organization_ack_batch_command_id
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND organization_acknowledgement IS NOT NULL AND octet_length(organization_acknowledgement) BETWEEN 1 AND 375
   AND organization_ack_key_version IS NOT NULL AND organization_ack_key_version BETWEEN 1 AND 4294967295
   AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL
   AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
   AND authorization_acknowledgement IS NULL AND authorization_ack_key_version IS NULL
   AND authorization_ack_batch_command_id IS NULL
   AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
  OR
  (consumer_id='authorization' AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND authorization_ack_batch_command_id IS NOT NULL AND octet_length(authorization_ack_batch_command_id)=16
   AND authorization_ack_batch_command_id<>decode(repeat('00',16),'hex')
   AND applied_command_id<>authorization_ack_batch_command_id
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND authorization_acknowledgement IS NOT NULL AND octet_length(authorization_acknowledgement) BETWEEN 1 AND 375
   AND authorization_ack_key_version IS NOT NULL AND authorization_ack_key_version BETWEEN 1 AND 4294967295
   AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL
   AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
   AND organization_acknowledgement IS NULL AND organization_ack_key_version IS NULL
   AND organization_ack_batch_command_id IS NULL
   AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
  OR
  (consumer_id IN ('scim','scim/organization') AND state='applied'
   AND applied_command_id IS NOT NULL AND octet_length(applied_command_id)=16
   AND applied_command_id<>decode(repeat('00',16),'hex')
   AND applied_at IS NOT NULL AND isfinite(applied_at)
   AND scim_acknowledgement IS NOT NULL AND octet_length(scim_acknowledgement) BETWEEN 1 AND 375
   AND scim_ack_key_version IS NOT NULL AND scim_ack_key_version BETWEEN 1 AND 4294967295
   AND session_ack_command_id IS NULL AND session_ack_digest IS NULL
   AND cache_acknowledgement IS NULL AND cache_ack_key_version IS NULL
   AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
   AND organization_acknowledgement IS NULL AND organization_ack_key_version IS NULL
   AND organization_ack_batch_command_id IS NULL
   AND authorization_acknowledgement IS NULL AND authorization_ack_key_version IS NULL
   AND authorization_ack_batch_command_id IS NULL)
 ) NOT VALID;
DO $expand$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
   AND c.conname='provider_deletion_consumers_authorization_application_check'
   AND c.contype='c' AND c.convalidated AND NOT c.connoinherit
   AND c.conislocal AND c.coninhcount=0
   AND (SELECT count(*) FROM pg_catalog.pg_attribute a
    WHERE a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey)
     AND NOT a.attisdropped AND NOT a.attnotnull AND NOT a.atthasdef
     AND a.attgenerated='' AND a.attidentity='' AND a.attndims=0
     AND ((a.attname='scim_acknowledgement' AND a.atttypid='bytea'::regtype)
      OR (a.attname='scim_ack_key_version' AND a.atttypid='bigint'::regtype)))=2
 ) OR EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='sso_providers.provider_deletion_consumers'::regclass
   AND c.conname='provider_deletion_consumers_scim_application_check'
 ) THEN
  RAISE EXCEPTION 'provider deletion completed SCIM consumer constraint does not match'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_authorization_application_check';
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
  RAISE EXCEPTION 'provider deletion consumer application trigger does not match'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
 END IF;
END;
$expand$;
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
  OR OLD.consumer_id NOT IN ('identity/session','identity/session/valkey','audit','organization','authorization','scim','scim/organization')
  OR OLD.state<>'pending' OR NEW.state IS DISTINCT FROM 'applied' THEN
  RAISE EXCEPTION 'provider deletion consumer permits one exact session, cache, audit, organization, authorization or SCIM application'
   USING ERRCODE='23514', CONSTRAINT='provider_deletion_consumers_session_application_guard';
 END IF;
 RETURN NEW;
END;
$guard$;`

// The predecessor remains validated until the wider CHECK has validated. Keep
// its canonical name continuously available to old writers and readiness probes.
const providerDeletionSCIMOrganizationConsumerValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_consumers
 VALIDATE CONSTRAINT provider_deletion_consumers_scim_organization_application_check;
ALTER TABLE sso_providers.provider_deletion_consumers
 DROP CONSTRAINT provider_deletion_consumers_authorization_application_check;
ALTER TABLE sso_providers.provider_deletion_consumers
 RENAME CONSTRAINT provider_deletion_consumers_scim_organization_application_check TO provider_deletion_consumers_authorization_application_check;`
