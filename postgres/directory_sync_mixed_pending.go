package postgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ResumePendingGeneration finds and resumes the retained original for one known
// provider under the configured tenant, organization and connection. It accepts
// no generation ID or replacement input and exposes no discovery result. Only
// a retained mixed service may use it; explicit-input services return
// ErrInvalidInput. Missing, foreign, running without retained work, or settled
// work returns ErrForbidden. ResumeGeneration independently rechecks current
// source and service-account authority before recovering original receipts or
// applying a suffix. Cancellation reconciles only the committed original prefix.
func (s *DirectoryMixedSyncService) ResumePendingGeneration(ctx context.Context, provider sso.ProviderID) (out sso.DirectoryApplyResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = sso.DirectoryApplyResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || s.custody == nil || ctx == nil || !providerID(string(provider)) {
		return out, sso.ErrInvalidInput
	}
	core := s.core
	ctx, cancel := context.WithTimeout(ctx, core.scope.MaximumDuration)
	defer cancel()
	var id string
	err = core.pool.Raw().QueryRow(ctx, directoryReadPendingMixedGenerationSQL,
		string(core.scope.TenantID), string(core.scope.OrganizationID), string(provider), core.scope.ConnectionID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	return s.ResumeGeneration(ctx, identity.CommandID(id))
}

// Keep the literal open-state predicate aligned with
// sso_directory_sync_one_open_generation: its four-axis uniqueness bounds this
// lookup independently of historical generations and mapping versions.
const directoryReadPendingMixedGenerationSQL = `SELECT generation_id FROM sso_providers.directory_sync_generations
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND state IN ('running','reconciling','canceling') AND state IN ('reconciling','canceling')
 AND pending_original IS NOT NULL LIMIT 1`
