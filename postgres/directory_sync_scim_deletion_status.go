package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// DirectorySyncSCIMDeletionDirectoryWork is a detached, read-only snapshot of
// open work for one exact pending managed SCIM deletion. Present=false is the
// explicit zero result: no open generation in this snapshot, not completion or
// stable exhaustion. When present, GenerationID is the original Start command,
// State is its existing state, and BatchHeld reports only whether one batch is
// retained. No child, grant, cursor or batch commitment is disclosed. This value
// grants no mutation, consumer acknowledgement, signing or closure authority.
type DirectorySyncSCIMDeletionDirectoryWork struct {
	Present      bool
	GenerationID identity.CommandID
	State        DirectorySyncState
	BatchHeld    bool
}

func (DirectorySyncSCIMDeletionDirectoryWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.DirectorySyncSCIMDeletionDirectoryWork(redacted)"))
}

// MarshalJSON refuses implicit serialization of the exported identifiers.
func (DirectorySyncSCIMDeletionDirectoryWork) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// MarshalText refuses implicit serialization of the exported identifiers.
func (DirectorySyncSCIMDeletionDirectoryWork) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ObserveSCIMDeletionDirectoryWork reads current open work across every stored
// generation and mapping version of the selected tenant/organization/provider/
// connection. Select the exact trusted source with WithManagedSCIMSource. The
// current human must have fresh org:sso-write authority before and after the
// read; the same pending SCIM deletion is also rechecked before disclosure.
// Missing or changed admission fails closed, never as an empty snapshot. The
// bounded primary read takes no row locks, writes no journal or state, and needs
// no provisioning bearer. It cannot settle work or close a deletion consumer;
// any later mutation must independently admit and fence its current authority.
func (s *DirectorySyncService) ObserveSCIMDeletionDirectoryWork(ctx context.Context,
	deletion scimpostgres.ConnectionDeletionBulkScope,
) (DirectorySyncSCIMDeletionDirectoryWork, error) {
	var zero DirectorySyncSCIMDeletionDirectoryWork
	if s == nil || s.provider == nil || s.provider.pool == nil || s.authority == nil || ctx == nil {
		return zero, sso.ErrInvalidInput
	}
	source, selected := s.scimSource.(*scimpostgres.ManagedDirectoryStartSource)
	if !selected || source == nil {
		return zero, sso.ErrInvalidInput
	}
	p := s.provider
	c := deletion.Connection
	if c.TenantID != p.authentication.TenantID || string(c.OrganizationID) != p.updateOrganization || string(c.ProviderConnectionID) != s.connection {
		return zero, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	if _, err := p.admitFreshProviderWrite(ctx, s.authority.ObserveDirectorySyncAuthorization); err != nil {
		return zero, err
	}
	if err := source.ObservePendingDeletion(ctx, deletion); err != nil {
		return zero, providerError(ctx, err)
	}
	rows, err := p.pool.Raw().Query(ctx, directorySCIMDeletionWorkSQL,
		string(c.TenantID), string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	observed, err := readDirectorySCIMDeletionWork(rows)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if _, err := p.admitFreshProviderWrite(ctx, s.authority.ObserveDirectorySyncAuthorization); err != nil {
		return zero, err
	}
	if err := source.ObservePendingDeletion(ctx, deletion); err != nil {
		return zero, providerError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return observed, nil
}

// The literal state predicate matches sso_directory_sync_one_open_generation.
// Do not filter by a caller's generation or mapping version: older open work
// still belongs to this source. LIMIT 2 detects a broken uniqueness invariant
// without reading unbounded history or silently choosing one open generation.
const directorySCIMDeletionWorkSQL = `SELECT generation_id,state,pending_batch IS NOT NULL
 FROM sso_providers.directory_sync_generations
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND state IN ('running','reconciling','canceling') LIMIT 2`

func readDirectorySCIMDeletionWork(rows pgx.Rows) (DirectorySyncSCIMDeletionDirectoryWork, error) {
	defer rows.Close()
	var zero DirectorySyncSCIMDeletionDirectoryWork
	if !rows.Next() {
		return zero, rows.Err()
	}
	var id, state string
	var held bool
	if err := rows.Scan(&id, &state, &held); err != nil {
		return zero, err
	}
	parsed, err := identity.ParseCommandID(id)
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	current := DirectorySyncState(state)
	switch current {
	case DirectorySyncRunning:
	case DirectorySyncReconciling, DirectorySyncCanceling:
		if !held {
			return zero, sso.ErrUnavailable
		}
	default:
		return zero, sso.ErrUnavailable
	}
	if rows.Next() {
		return zero, sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	return DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: parsed, State: current, BatchHeld: held}, nil
}
