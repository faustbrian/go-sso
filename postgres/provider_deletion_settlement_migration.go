package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSettlementMigrationSource retains the terminal SSO owner
// receipt alongside, not in place of, its original pending admission. Install
// after all provider deletion consumer proof migrations. Use two unused,
// ascending positive history versions within the ledger's signed range.
//
// The first phase permits earlier admission writers and retains the original
// pending-state CHECK. Validation activates the terminal shape without a data
// rewrite. The protected native settlement must separately verify every
// consumer, authority, both holds and the deadline. There is no down migration:
// rolling back application code must not erase a committed terminal receipt.
type ProviderDeletionSettlementMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ProviderDeletionSettlementMigrationSource{}

// Load returns two deterministic, transactional phases without I/O.
func (s ProviderDeletionSettlementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "sso_provider_deletion_settlement", migrations.TransactionModeDefault, providerDeletionSettlementSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "sso_provider_deletion_settlement_validate", migrations.TransactionModeDefault, providerDeletionSettlementValidationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expansion, validation}, nil
}

const providerDeletionSettlementSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_cascades
 ADD COLUMN terminal_command_id bytea,
 ADD COLUMN terminal_event_id text COLLATE "C",
 ADD COLUMN terminal_version numeric(20,0),
 ADD COLUMN terminal_at timestamptz,
 ADD CONSTRAINT provider_deletion_cascades_terminal_check CHECK (
  (state='pending' AND num_nonnulls(terminal_command_id,terminal_event_id,terminal_version,terminal_at)=0)
  OR (state='deleted' AND num_nonnulls(terminal_command_id,terminal_event_id,terminal_version,terminal_at)=4
   AND octet_length(terminal_command_id)=16 AND terminal_command_id<>decode(repeat('00',16),'hex')
   AND terminal_event_id ~ '^[0-9a-f]{64}$' AND terminal_event_id<>trigger_event_id
   AND aggregate_version<18446744073709551615 AND terminal_version=aggregate_version+1
   AND NOT legal_hold AND isfinite(terminal_at) AND terminal_at>=requested_at AND terminal_at<deadline)
 ) NOT VALID;

CREATE FUNCTION sso_providers.keep_provider_deletion_settlement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.state='pending' THEN RETURN NEW; END IF;
 ELSIF TG_OP='UPDATE' THEN
  IF OLD.state='pending' AND NEW.state='deleted'
   AND (NEW.cascade_id,NEW.generation,NEW.command_id,NEW.manifest_version,NEW.aggregate_version,NEW.organization_version,
        NEW.trigger_event_id,NEW.trigger_event_type,NEW.trigger_schema_version,NEW.requested_at,NEW.deadline,NEW.legal_hold,NEW.legal_hold_version)
    IS NOT DISTINCT FROM
       (OLD.cascade_id,OLD.generation,OLD.command_id,OLD.manifest_version,OLD.aggregate_version,OLD.organization_version,
        OLD.trigger_event_id,OLD.trigger_event_type,OLD.trigger_schema_version,OLD.requested_at,OLD.deadline,OLD.legal_hold,OLD.legal_hold_version)
  THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION 'provider deletion admission and terminal receipt must be retained'
  USING ERRCODE='23514', CONSTRAINT='provider_deletion_cascades_settlement_guard';
END;
$guard$;
CREATE TRIGGER provider_deletion_cascades_settlement_guard
 BEFORE INSERT OR UPDATE OR DELETE ON sso_providers.provider_deletion_cascades
 FOR EACH ROW EXECUTE FUNCTION sso_providers.keep_provider_deletion_settlement();
CREATE TRIGGER provider_deletion_cascades_no_truncate
 BEFORE TRUNCATE ON sso_providers.provider_deletion_cascades
 FOR EACH STATEMENT EXECUTE FUNCTION sso_providers.keep_provider_deletion_settlement();`

const providerDeletionSettlementValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_deletion_cascades
 VALIDATE CONSTRAINT provider_deletion_cascades_terminal_check;
ALTER TABLE sso_providers.provider_deletion_cascades
 DROP CONSTRAINT provider_deletion_cascades_state_check;`
