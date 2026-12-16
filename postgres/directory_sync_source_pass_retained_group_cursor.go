package postgres

import (
	"context"
	"strconv"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// Organization's checkpoint is deliberately unauthenticated. Persist it only
// through the incumbent envelope owner and generation cursor column, with a
// separate purpose and the original source scope/epoch/cutoff. It is never a
// public transport cursor, child receipt or independent checkpoint store.
func directorySourcePassRetainedGroupCursorContext(key directorySourcePassGeneration, before directorySourcePassFrontier) (envelope.Context, error) {
	g, scope := key.generation, key.scope
	return envelope.NewContext(map[string]string{
		"owner": "sso/directory-source-pass-retained-group-cursor-v1", "tenant": string(scope.TenantID),
		"organization": string(scope.OrganizationID), "provider": scope.ProviderID, "connection": scope.ConnectionID,
		"generation-id": string(g.ID), "generation": strconv.FormatUint(g.Number, 10),
		"provider-version": strconv.FormatUint(g.ProviderVersion, 10), "mapping-version": strconv.FormatUint(g.MappingVersion, 10),
		"connection-version": strconv.FormatUint(before.connectionVersion, 10), "source-epoch": strconv.FormatUint(before.epoch, 10),
		"source-cutoff": before.validUntil.UTC().Format(time.RFC3339Nano),
	})
}

func (s *DirectoryMixedSyncService) sealSourcePassRetainedGroupCursor(ctx context.Context, key directorySourcePassGeneration,
	before directorySourcePassFrontier, cursor organizationpg.DirectoryTeamMemberInventoryCursor) ([]byte, error) {
	checkpoint, err := organizationpg.ExportDirectoryTeamMemberInventoryCursor(directorySourcePassRetainedScope(key), cursor)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	defer clear(checkpoint)
	aad, err := directorySourcePassRetainedGroupCursorContext(key, before)
	if err != nil {
		return nil, sso.ErrForbidden
	}
	wire, err := s.custody.payload.seal(ctx, aad, checkpoint, 8192)
	return wire, providerError(ctx, err)
}

func (s *DirectoryMixedSyncService) openSourcePassRetainedGroupCursor(ctx context.Context, key directorySourcePassGeneration,
	before directorySourcePassFrontier) (organizationpg.DirectoryTeamMemberInventoryCursor, error) {
	var zero organizationpg.DirectoryTeamMemberInventoryCursor
	aad, err := directorySourcePassRetainedGroupCursorContext(key, before)
	if err != nil {
		return zero, sso.ErrForbidden
	}
	checkpoint, err := s.custody.payload.open(ctx, aad, before.cursor, 8192, 931)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	defer clear(checkpoint)
	cursor, err := organizationpg.RestoreDirectoryTeamMemberInventoryCursor(directorySourcePassRetainedScope(key), checkpoint)
	return cursor, providerError(ctx, err)
}
