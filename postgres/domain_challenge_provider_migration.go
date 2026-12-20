package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// DomainChallengeProviderMigrationSource appends optional immutable provider
// ID/version metadata to generation history. Existing domain-only rows and
// original migration identities remain unchanged. Install the original
// generation history and ProviderUpdateMigrationSource before selecting the
// provider-bound service; rollback retains this additive custody history.
type DomainChallengeProviderMigrationSource struct{ Version migrations.Version }

func (s DomainChallengeProviderMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "sso_domain_challenge_provider_binding", migrations.TransactionModeDefault, `SET LOCAL lock_timeout='1s';
ALTER TABLE sso.domain_challenge_generation_history
 ADD COLUMN provider_id text COLLATE "C",
 ADD COLUMN provider_version identity.version,
 ADD CONSTRAINT domain_challenge_provider_binding CHECK(
 (provider_id IS NULL AND provider_version IS NULL) OR
 (provider_id IS NOT NULL AND provider_version IS NOT NULL AND generation=1 AND octet_length(provider_id) BETWEEN 1 AND 128)) NOT VALID;
CREATE FUNCTION sso.domain_challenge_provider_slot_retained() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM sso.domain_challenge_generation_history h
  WHERE h.tenant_id=OLD.tenant_id AND h.organization_id=OLD.organization_id
  AND h.claim_id=OLD.claim_id AND h.generation=OLD.generation AND h.provider_id IS NOT NULL) THEN
  RAISE EXCEPTION 'provider-bound domain selection retained' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$$;
CREATE TRIGGER domain_challenge_provider_slot_retained
 BEFORE UPDATE ON sso.domain_challenge_generation_slots
 FOR EACH ROW EXECUTE FUNCTION sso.domain_challenge_provider_slot_retained();`, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}
