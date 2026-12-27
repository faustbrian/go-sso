package postgres

import (
	"context"
	"math"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// SSOOrganizationDeletionTokenErasureMigrationSource adds the
// organization-deleted reason to enterprise token erasure. Install after
// ProviderTokenErasureMigrationSource. The expansion replaces the erasure
// check under the same name, NOT VALID under a 5s lock_timeout, so writes
// keep the full rule; the validation step validates it and must commit
// separately. Rollback retains this forward history.
type SSOOrganizationDeletionTokenErasureMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SSOOrganizationDeletionTokenErasureMigrationSource{}

// Load returns the expansion and validation without I/O.
func (s SSOOrganizationDeletionTokenErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return loadExpandValidate(ctx, s.Version, s.ValidationVersion, "sso_organization_deletion_token_erasure",
		ssoOrganizationDeletionTokenErasureSQL, ssoOrganizationDeletionTokenErasureValidationSQL)
}

const ssoOrganizationDeletionTokenErasureSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='sso_providers.provider_login_token_sets'::regclass
   AND conname='provider_login_token_sets_erasure_check') THEN
  RAISE EXCEPTION 'install ProviderTokenErasureMigrationSource before SSOOrganizationDeletionTokenErasureMigrationSource';
 END IF;
END $$;
ALTER TABLE sso_providers.provider_login_token_sets
 DROP CONSTRAINT provider_login_token_sets_erasure_check,
 ADD CONSTRAINT provider_login_token_sets_erasure_check CHECK (
  (local_disposition='erased' AND erasure_reason IN ('unlinked','user-anonymized','provider-deleted','organization-deleted')
   AND erasure_source IS NOT NULL AND octet_length(erasure_source)=16
   AND erasure_at IS NOT NULL AND isfinite(erasure_at)
   AND erasure_ciphertext_digest IS NOT NULL AND octet_length(erasure_ciphertext_digest)=32)
  OR (local_disposition<>'erased' AND erasure_reason IS NULL AND erasure_source IS NULL
   AND erasure_at IS NULL AND erasure_ciphertext_digest IS NULL)
 ) NOT VALID;`

const ssoOrganizationDeletionTokenErasureValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_login_token_sets
 VALIDATE CONSTRAINT provider_login_token_sets_erasure_check;`

// SSOOrganizationDeletionDomainChallengeMigrationSource lets organization
// deletion erase the capability envelope that each retained domain challenge
// generation keeps. The history stays immutable otherwise: the only allowed
// change sets capability_envelope to NULL together with its erasure source
// and time, once. Install it after, and whenever, the domain challenge
// generation history is installed, even when domain verification is not
// composed: a present history is always swept.
// The expansion runs under a 5s lock_timeout and adds its check NOT VALID;
// the validation step validates it and must commit separately. Rollback
// retains this forward history.
type SSOOrganizationDeletionDomainChallengeMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SSOOrganizationDeletionDomainChallengeMigrationSource{}

// Load returns the expansion and validation without I/O.
func (s SSOOrganizationDeletionDomainChallengeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return loadExpandValidate(ctx, s.Version, s.ValidationVersion, "sso_organization_deletion_domain_challenge",
		ssoOrganizationDeletionDomainChallengeSQL, ssoOrganizationDeletionDomainChallengeValidationSQL)
}

const ssoOrganizationDeletionDomainChallengeSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso.domain_challenge_generation_history
 ADD COLUMN capability_erasure_source bytea,
 ADD COLUMN capability_erased_at timestamptz,
 ALTER COLUMN capability_envelope DROP NOT NULL,
 ADD CONSTRAINT domain_challenge_generation_capability_erasure_check CHECK (
  (capability_envelope IS NOT NULL AND capability_erasure_source IS NULL AND capability_erased_at IS NULL)
  OR (capability_envelope IS NULL AND capability_erasure_source IS NOT NULL AND octet_length(capability_erasure_source)=16
   AND capability_erased_at IS NOT NULL AND isfinite(capability_erased_at))
 ) NOT VALID;
CREATE OR REPLACE FUNCTION sso.domain_challenge_generation_history_immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.capability_envelope IS NOT NULL AND NEW.capability_envelope IS NULL
  AND (to_jsonb(NEW)-ARRAY['capability_envelope','capability_erasure_source','capability_erased_at'])
   IS NOT DISTINCT FROM (to_jsonb(OLD)-ARRAY['capability_envelope','capability_erasure_source','capability_erased_at']) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'SSO domain challenge generation history immutable' USING ERRCODE='23514';
END
$$;`

const ssoOrganizationDeletionDomainChallengeValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso.domain_challenge_generation_history
 VALIDATE CONSTRAINT domain_challenge_generation_capability_erasure_check;`

// SSOOrganizationDeletionAcknowledgementMigrationSource adds the "sso"
// consumer's signed organization-deletion acknowledgement table, in an
// existing schema the host selects. Forward-only.
type SSOOrganizationDeletionAcknowledgementMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = SSOOrganizationDeletionAcknowledgementMigrationSource{}

// Load constructs one transactional migration without I/O.
func (s SSOOrganizationDeletionAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !ssoAcknowledgementSchemaPattern.MatchString(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(ssoOrganizationDeletionAcknowledgementSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "sso_organization_deletion_acknowledgements", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

const ssoOrganizationDeletionAcknowledgementSQL = `CREATE TABLE @schema@.sso_organization_deletion_acknowledgements(
 tenant_id text COLLATE "C" NOT NULL CHECK(octet_length(tenant_id) BETWEEN 1 AND 128),
 organization_id text COLLATE "C" NOT NULL CHECK(octet_length(organization_id) BETWEEN 1 AND 128),
 cascade_id text COLLATE "C" NOT NULL CHECK(octet_length(cascade_id)=22),
 generation numeric(20,0) NOT NULL CHECK(generation>=1),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 65536),
 PRIMARY KEY(tenant_id,organization_id,cascade_id,generation)
);
CREATE FUNCTION @schema@.keep_sso_organization_deletion_acknowledgement() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 RAISE EXCEPTION 'sso organization deletion acknowledgement is immutable' USING ERRCODE='23514';
END
$$;
CREATE TRIGGER keep_sso_organization_deletion_acknowledgement
 BEFORE UPDATE OR DELETE ON @schema@.sso_organization_deletion_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION @schema@.keep_sso_organization_deletion_acknowledgement();`

func loadExpandValidate(ctx context.Context, version, validation migrations.Version, name, expandSQL, validateSQL string) ([]migrations.Migration, error) {
	if ctx == nil || version == 0 || validation <= version || validation > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(version, name, migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	validate, err := migrations.NewMigration(validation, name+"_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

// SSOOrganizationDeletionGrantRevocationMigrationSource lets the grant fence
// and the revocation receipt record an organization deletion's revocation
// attempt under its own purpose, identity.sso.organization-deletion.revoke-grant.
// Install after ProviderGrantRevocationReceiptMigrationSource. The expansion
// replaces both purpose checks under their names NOT VALID under a 5s
// lock_timeout; the validation step validates them and must commit
// separately. Rollback retains this forward history.
type SSOOrganizationDeletionGrantRevocationMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = SSOOrganizationDeletionGrantRevocationMigrationSource{}

// Load returns the expansion and validation without I/O.
func (s SSOOrganizationDeletionGrantRevocationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return loadExpandValidate(ctx, s.Version, s.ValidationVersion, "sso_organization_deletion_grant_revocation",
		ssoOrganizationDeletionGrantRevocationSQL, ssoOrganizationDeletionGrantRevocationValidationSQL)
}

const ssoOrganizationDeletionGrantRevocationSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='sso_providers.provider_grant_fences'::regclass
   AND conname='provider_grant_fences_attempt_purpose_check' AND contype='c')
  OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='sso_providers.provider_grant_revocation_receipts'::regclass
   AND conname='provider_grant_revocation_receipts_attempt_purpose_check' AND contype='c') THEN
  RAISE EXCEPTION 'install ProviderGrantFenceMigrationSource and ProviderGrantRevocationReceiptMigrationSource, whose attempt purpose checks SSOOrganizationDeletionGrantRevocationMigrationSource replaces';
 END IF;
END $$;
ALTER TABLE sso_providers.provider_grant_fences
 DROP CONSTRAINT provider_grant_fences_attempt_purpose_check,
 ADD CONSTRAINT provider_grant_fences_attempt_purpose_check CHECK(attempt_purpose IN
  ('identity.sso.provider-token.revoke','identity.sso.provider-token.refresh','identity.sso.organization-deletion.revoke-grant')) NOT VALID;
ALTER TABLE sso_providers.provider_grant_revocation_receipts
 DROP CONSTRAINT provider_grant_revocation_receipts_attempt_purpose_check,
 ADD CONSTRAINT provider_grant_revocation_receipts_attempt_purpose_check CHECK(attempt_purpose IN
  ('identity.sso.provider-token.revoke','identity.sso.organization-deletion.revoke-grant')) NOT VALID;`

const ssoOrganizationDeletionGrantRevocationValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE sso_providers.provider_grant_fences VALIDATE CONSTRAINT provider_grant_fences_attempt_purpose_check;
ALTER TABLE sso_providers.provider_grant_revocation_receipts VALIDATE CONSTRAINT provider_grant_revocation_receipts_attempt_purpose_check;`
