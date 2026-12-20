package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// DomainChallengeGenerationMigrationSource creates separate selected-generation
// custody after the original domain-challenge history. It neither migrates old
// challenges nor selects a serving or proof-consumption profile. Apply this
// schema before constructing the new storage; code rollback retains its history.
type DomainChallengeGenerationMigrationSource struct{ Version migrations.Version }

func (s DomainChallengeGenerationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "sso_domain_challenge_generations", migrations.TransactionModeDefault,
		domainChallengeGenerationSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

// All constraints and triggers concern new empty SSO tables. No legacy
// challenge, organization proof, claim, command or identity table is altered.
const domainChallengeGenerationSQL = `SET LOCAL lock_timeout='1s';
CREATE TABLE sso.domain_challenge_generation_history(
 tenant_id text COLLATE "C" NOT NULL CHECK(octet_length(tenant_id) BETWEEN 1 AND 128),
 organization_id text COLLATE "C" NOT NULL CHECK(octet_length(organization_id) BETWEEN 1 AND 128),
 claim_id text COLLATE "C" NOT NULL CHECK(octet_length(claim_id) BETWEEN 1 AND 128),
 ownership_version identity.version NOT NULL,
 claim_version identity.version NOT NULL CHECK(claim_version=1),
 canonical_domain text COLLATE "C" NOT NULL CHECK(octet_length(canonical_domain) BETWEEN 3 AND 253),
 generation identity.version NOT NULL,
 method text COLLATE "C" NOT NULL CHECK(method IN ('dns','https')),
 actor_id text COLLATE "C" NOT NULL CHECK(octet_length(actor_id) BETWEEN 1 AND 128),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(octet_length(command_id)=22),
 fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 preparation_generation identity.version NOT NULL,
 execution_generation identity.version NOT NULL CHECK(execution_generation>=preparation_generation),
 challenge_digest bytea NOT NULL CHECK(octet_length(challenge_digest)=32),
 capability_envelope bytea NOT NULL CHECK(octet_length(capability_envelope) BETWEEN 1 AND 65536),
 preparation_digest bytea NOT NULL CHECK(octet_length(preparation_digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '24 hours'),
 PRIMARY KEY(tenant_id,organization_id,claim_id,generation),
 UNIQUE(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
);
CREATE TABLE sso.domain_challenge_generation_slots(
 tenant_id text COLLATE "C" NOT NULL,
 organization_id text COLLATE "C" NOT NULL,
 claim_id text COLLATE "C" NOT NULL,
 ownership_version identity.version NOT NULL,
 claim_version identity.version NOT NULL,
 canonical_domain text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 PRIMARY KEY(tenant_id,organization_id,claim_id),
 FOREIGN KEY(tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 REFERENCES sso.domain_challenge_generation_history
 (tenant_id,organization_id,claim_id,generation,ownership_version,claim_version,canonical_domain)
 DEFERRABLE INITIALLY DEFERRED
);
CREATE FUNCTION sso.domain_challenge_generation_history_immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 RAISE EXCEPTION 'SSO domain challenge generation history immutable' USING ERRCODE='23514';
END
$$;
CREATE TRIGGER domain_challenge_generation_history_immutable
 BEFORE UPDATE OR DELETE ON sso.domain_challenge_generation_history
 FOR EACH ROW EXECUTE FUNCTION sso.domain_challenge_generation_history_immutable();
CREATE FUNCTION sso.domain_challenge_generation_slot_transition() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'SSO domain challenge selected slot retained' USING ERRCODE='23514';
 ELSIF TG_OP='INSERT' THEN
  IF NEW.generation<>1 THEN
   RAISE EXCEPTION 'SSO domain challenge first generation required' USING ERRCODE='23514';
  END IF;
 ELSIF ROW(NEW.tenant_id,NEW.organization_id,NEW.claim_id,NEW.ownership_version,NEW.claim_version,NEW.canonical_domain)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.organization_id,OLD.claim_id,OLD.ownership_version,OLD.claim_version,OLD.canonical_domain)
  OR NEW.generation<>OLD.generation+1 THEN
  RAISE EXCEPTION 'SSO domain challenge exact successor required' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$$;
CREATE TRIGGER domain_challenge_generation_slot_transition
 BEFORE INSERT OR UPDATE OR DELETE ON sso.domain_challenge_generation_slots
 FOR EACH ROW EXECUTE FUNCTION sso.domain_challenge_generation_slot_transition();
CREATE FUNCTION sso.domain_challenge_generation_selected_insert() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM sso.domain_challenge_generation_slots s
  WHERE (s.tenant_id,s.organization_id,s.claim_id,s.ownership_version,s.claim_version,s.canonical_domain,s.generation)=
  (NEW.tenant_id,NEW.organization_id,NEW.claim_id,NEW.ownership_version,NEW.claim_version,NEW.canonical_domain,NEW.generation)) THEN
  RAISE EXCEPTION 'SSO domain challenge inserted generation must be selected' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER domain_challenge_generation_selected_insert
 AFTER INSERT ON sso.domain_challenge_generation_history DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION sso.domain_challenge_generation_selected_insert();`
