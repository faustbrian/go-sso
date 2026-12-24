package postgres

import (
	"context"
	"math"
	"regexp"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

var ssoAcknowledgementSchemaPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// UserAnonymizeSSOAcknowledgementMigrationSource adds the "sso" consumer's
// generation-bound signed acknowledgement table for user anonymization, in
// an existing schema the host selects. A host that composes SSO selects
// sso_providers; one that does not may select any of its own schemas and
// acknowledge not_applicable without installing the provider schema. Install
// after the identity user-anonymization cascade migration; the step refuses
// to run without it. Forward-only.
type UserAnonymizeSSOAcknowledgementMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeSSOAcknowledgementMigrationSource{}

// Load constructs one transactional migration without I/O.
func (s UserAnonymizeSSOAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !ssoAcknowledgementSchemaPattern.MatchString(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeSSOAcknowledgementSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "sso_user_anonymize_acknowledgements", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

const userAnonymizeSSOAcknowledgementSQL = `SET LOCAL lock_timeout='5s';
DO $$
BEGIN
 IF to_regclass('identity.user_anonymize_consumers') IS NULL THEN
  RAISE EXCEPTION 'install the identity user-anonymization cascade migration before the SSO acknowledgement';
 END IF;
END $$;
CREATE TABLE @schema@.sso_user_anonymize_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'sso' CHECK(consumer_id='sso'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION @schema@.keep_sso_user_anonymize_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'SSO user anonymization acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='sso_user_anonymize_acknowledgement_guard';
END;
$guard$;
CREATE TRIGGER sso_user_anonymize_acknowledgement_guard
 BEFORE UPDATE OR DELETE ON @schema@.sso_user_anonymize_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_sso_user_anonymize_acknowledgement();`
