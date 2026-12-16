package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// The root batch contract bounds 1000 children and each source field to 128
// bytes. One MiB accommodates that complete typed input without truncation.
const directoryMixedOriginalMaximum = 1 << 20
const directoryMixedOriginalWireMaximum = directoryMixedOriginalMaximum + credentialEnvelopeOverheadMaximumBytes

type directoryMixedCustody struct{ payload providerLoginPayloadConfig }

// NewRetainedDirectoryMixedSyncService selects the standalone mixed executor
// with sealed, pending-only original input custody. Install
// DirectorySyncMixedCustodyMigrationSource before use. The caller retains the
// pool, source, concurrent-safe policy owners and envelope owner for the service
// and recovery lifetime. The key reference follows the provider custody rules.
// Missing or invalid custody returns ErrInvalidInput; construction performs no
// I/O, authorization calls or key lookup and starts no workers. Apply and Resume
// still require fresh service-account authorization under the configured scope.
func NewRetainedDirectoryMixedSyncService(pool *database.Pool, scope DirectoryGroupSyncConfig, c DirectorySyncMixedConfig, crypto *envelope.Service, keyReference string) (*DirectoryMixedSyncService, error) {
	if crypto == nil || !providerID(keyReference) {
		return nil, sso.ErrInvalidInput
	}
	worker, err := NewDirectoryMixedSyncService(pool, scope, c)
	if err != nil {
		return nil, err
	}
	worker.custody = &directoryMixedCustody{payload: providerLoginPayloadConfig{Envelope: crypto, KeyReference: keyReference}}
	return worker, nil
}

// WithRetainedMixedChildren selects the existing mixed executor with sealed,
// pending-only original input custody. Install DirectorySyncMixedCustodyMigrationSource
// first. It borrows the provider's existing envelope owner and key reference;
// NewDirectoryMixedSyncService and WithMixedChildren retain explicit-input behavior.
// No worker is started. Confidential input is erased atomically when the held
// batch settles or cancellation closes its committed prefix.
func (s *DirectorySyncService) WithRetainedMixedChildren(c DirectorySyncMixedConfig) (*DirectoryMixedSyncService, error) {
	if s == nil || s.provider == nil {
		return nil, sso.ErrInvalidInput
	}
	p := s.provider
	return NewRetainedDirectoryMixedSyncService(p.pool, DirectoryGroupSyncConfig{
		TenantID: p.authentication.TenantID, OrganizationID: organization.ID(p.updateOrganization), ConnectionID: s.connection,
		Clock: p.config.Clock, MaximumDuration: p.config.MaximumDuration, PolicyID: p.config.PolicyID, PolicyVersion: p.config.PolicyVersion,
		Coordinator: p.config.Coordinator,
	}, c, p.config.Envelope, p.config.KeyReference)
}

// ResumeGeneration recovers only the original pending mixed batch using the
// exact configured source and fresh service-account authorization. It accepts
// no replacement input and grants no authority from the opaque ID. Settled or
// canceled-closed custody returns ErrForbidden; callers needing exact terminal
// replay continue to use ApplyGeneration with their original explicit request.
func (s *DirectoryMixedSyncService) ResumeGeneration(ctx context.Context, id identity.CommandID) (out sso.DirectoryApplyResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = sso.DirectoryApplyResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || s.custody == nil || ctx == nil {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return out, sso.ErrInvalidInput
	}
	core := s.core
	ctx, cancel := context.WithTimeout(ctx, core.scope.MaximumDuration)
	defer cancel()
	stored, err := readDirectoryGeneration(ctx, core.pool, id, core.scope.TenantID, string(core.scope.OrganizationID), core.scope.ConnectionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	generation := stored.current
	if generation.State == DirectorySyncCanceling {
		result, selected, err := s.resumeCanceledSourcePass(ctx, generation)
		if selected || err != nil {
			return result, err
		}
	}
	batch := sso.DirectoryDeltaBatch{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ConnectionID: core.scope.ConnectionID,
		ProviderID: generation.Provider, Generation: generation.Number, MappingVersion: generation.MappingVersion, PredecessorCheckpoint: generation.Checkpoint}
	resolved, err := core.resolveBatch(ctx, id, batch)
	if err != nil {
		return out, err
	}
	if resolved.stored.current != generation || (generation.State != DirectorySyncReconciling && generation.State != DirectorySyncCanceling) {
		return out, sso.ErrForbidden
	}
	base := &directorySyncChild{service: core, generation: generation, batch: batch, admission: resolved.admission}
	var commitment, wire []byte
	err = core.pool.Raw().QueryRow(ctx, directoryReadRetainedMixedBatchSQL, string(id), string(batch.TenantID), string(batch.OrganizationID),
		string(batch.ProviderID), batch.ConnectionID, strconv.FormatUint(batch.Generation, 10), strconv.FormatUint(batch.MappingVersion, 10),
		strconv.FormatUint(generation.ProviderVersion, 10), batch.PredecessorCheckpoint[:]).Scan(&commitment, &wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, sso.ErrForbidden
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	defer clear(wire)
	if len(commitment) != 32 || len(wire) == 0 || !base.mayDisclose() {
		return out, sso.ErrForbidden
	}
	copy(base.commitment[:], commitment)
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		return out, err
	}
	plain, err := s.custody.payload.open(ctx, aad, wire, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
	if err != nil {
		return out, providerError(ctx, err)
	}
	defer clear(plain)
	request, err := decodeDirectoryMixedOriginal(plain)
	if err != nil || request.GenerationID != id || request.ProviderID != batch.ProviderID || request.MappingVersion != batch.MappingVersion ||
		request.PredecessorCheckpoint != batch.PredecessorCheckpoint || !base.mayDisclose() {
		return out, sso.ErrForbidden
	}
	batch.Deltas = request.Deltas
	selected, err := s.restoreDiscoveredWithdrawalProfile(batch, base.commitment)
	if err != nil {
		return out, err
	}
	if selected.activeRoleWithdrawal || selected.activeGroupWithdrawal {
		ctx, cancel = context.WithDeadline(ctx, resolved.admission.validUntil)
		defer cancel()
	}
	return selected.ApplyGeneration(ctx, request)
}

const directoryHoldRetainedMixedBatchSQL = `UPDATE sso_providers.directory_sync_generations
 SET state='reconciling',pending_batch=$10,version=version+1,pending_original=$11
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND state='running' AND pending_batch IS NULL
 AND version<18446744073709551614`

const directoryReadRetainedMixedBatchSQL = `SELECT pending_batch,pending_original FROM sso_providers.directory_sync_generations
 WHERE ` + directoryGroupGenerationKey + ` AND checkpoint=$9 AND state IN ('reconciling','canceling') AND pending_original IS NOT NULL`

func directoryMixedOriginalContext(base *directorySyncChild) (envelope.Context, error) {
	b, g := base.batch, base.generation
	return envelope.NewContext(map[string]string{"owner": "sso/directory-mixed-original-v1", "tenant": string(b.TenantID),
		"actor": string(base.admission.bindings.ActorID), "authority-namespace": string(base.admission.scope.PolicyNamespace),
		"organization": string(b.OrganizationID), "provider": string(b.ProviderID), "connection": b.ConnectionID, "generation-id": string(g.ID),
		"generation": strconv.FormatUint(g.Number, 10), "provider-version": strconv.FormatUint(g.ProviderVersion, 10),
		"mapping-version": strconv.FormatUint(g.MappingVersion, 10), "predecessor": hex.EncodeToString(b.PredecessorCheckpoint[:]),
		"batch": hex.EncodeToString(base.commitment[:])})
}

func (c *directoryMixedCustody) seal(ctx context.Context, base *directorySyncChild, request DirectoryMixedApplyRequest) ([]byte, error) {
	plain, err := encodeDirectoryMixedOriginal(request)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return c.sealPlain(ctx, base, plain)
}

func (c *directoryMixedCustody) sealSelectedPage(ctx context.Context, base *directorySyncChild, request DirectoryMixedApplyRequest,
	page directorySourcePassSettlementProposal, originalCutoff time.Time) ([]byte, error) {
	plain, err := encodeDirectoryMixedSourcePassOriginal(base, originalCutoff, request, &page)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return c.sealPlain(ctx, base, plain)
}

func (c *directoryMixedCustody) openSelectedPage(ctx context.Context, base *directorySyncChild, originalCutoff time.Time,
	wire []byte) (DirectoryMixedApplyRequest, directorySourcePassSettlementProposal, error) {
	var zeroRequest DirectoryMixedApplyRequest
	var zeroPage directorySourcePassSettlementProposal
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		return zeroRequest, zeroPage, err
	}
	plain, err := c.payload.open(ctx, aad, wire, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
	if err != nil {
		return zeroRequest, zeroPage, providerError(ctx, err)
	}
	defer clear(plain)
	request, page, err := decodeDirectoryMixedSourcePassOriginal(base, originalCutoff, plain)
	if err != nil || page == nil {
		return zeroRequest, zeroPage, sso.ErrForbidden
	}
	return request, *page, nil
}

func (c *directoryMixedCustody) sealPlain(ctx context.Context, base *directorySyncChild, plain []byte) ([]byte, error) {
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		return nil, err
	}
	wire, err := c.payload.seal(ctx, aad, plain, directoryMixedOriginalWireMaximum)
	return wire, providerError(ctx, err)
}
