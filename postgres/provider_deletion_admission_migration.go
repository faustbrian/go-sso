package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionAdmissionMigrationSource adds storage for a provider
// deletion's original pending result and frozen generation-one consumer set.
// Apply after ProviderMigrationSource, and before selecting the deletion
// writer. The existing feature-effect row remains the command's scope and
// transaction link. This source does not install a second command journal.
//
// It creates only empty tables and bounds acquisition of the referenced
// table's lock. There is no backfill or destructive down migration. Rolling
// back code preserves any previously committed cascade, hold and consumers.
type ProviderDeletionAdmissionMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = ProviderDeletionAdmissionMigrationSource{}

// Load returns one forward-only entry without I/O or side effects.
func (s ProviderDeletionAdmissionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "sso_provider_deletion_admission", migrations.TransactionModeDefault, providerDeletionAdmissionSQL, "")
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

// Only the admission phase exists here. A closure owner must add and enforce
// its own generation-bound checkpoints before the schema may admit terminal state.
const providerDeletionAdmissionSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE sso_providers.provider_deletion_cascades (
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation numeric(20,0) NOT NULL CHECK(generation=1),
 command_id text COLLATE "C" NOT NULL UNIQUE REFERENCES sso_providers.command_effects(command_id),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 aggregate_version numeric(20,0) NOT NULL CHECK(aggregate_version BETWEEN 2 AND 18446744073709551615),
 organization_version numeric(20,0) NOT NULL CHECK(organization_version BETWEEN 2 AND 18446744073709551615),
 trigger_event_id text COLLATE "C" NOT NULL UNIQUE CHECK(trigger_event_id ~ '^[0-9a-f]{64}$'),
 trigger_event_type text COLLATE "C" NOT NULL DEFAULT 'enterprise_provider.deletion_requested.v1' CHECK(trigger_event_type='enterprise_provider.deletion_requested.v1'),
 trigger_schema_version smallint NOT NULL CHECK(trigger_schema_version=1),
 requested_at timestamptz NOT NULL,
 deadline timestamptz NOT NULL CHECK(deadline-requested_at BETWEEN interval '1 hour' AND interval '720 hours'),
 legal_hold boolean NOT NULL,
 legal_hold_version numeric(20,0) NOT NULL CHECK(legal_hold_version BETWEEN 1 AND 18446744073709551615),
 state text COLLATE "C" NOT NULL CHECK(state='pending'),
 PRIMARY KEY(cascade_id,generation)
);
CREATE TABLE sso_providers.provider_deletion_consumers (
 cascade_id bytea NOT NULL,
 generation numeric(20,0) NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id IN
   ('sso','identity/session','identity/session/valkey','organization','scim','scim/organization','authorization','authorization/valkey','audit')),
 contract_version bigint NOT NULL CHECK(contract_version BETWEEN 1 AND 4294967295),
 contract_fingerprint bytea NOT NULL CHECK(octet_length(contract_fingerprint)=32 AND contract_fingerprint<>decode(repeat('00',32),'hex')),
 state text COLLATE "C" NOT NULL CHECK(state='pending'),
 PRIMARY KEY(cascade_id,generation,consumer_id),
 FOREIGN KEY(cascade_id,generation) REFERENCES sso_providers.provider_deletion_cascades(cascade_id,generation)
);`
