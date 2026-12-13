package postgres

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// DirectoryUserInventoryDriftPage is one bounded, resource-ID-ordered preview
// of the original source epoch. Complete exhausts only that traversal, not the
// generation, and never establishes removal or repair authority. A full page
// may require a final empty read. Byte overflow and errors expose no prefix,
// epoch or successor; retry the same selection with a larger valid byte budget.
type DirectoryUserInventoryDriftPage struct {
	Users    []DirectoryUserInventoryDriftEntry
	Epoch    scimpostgres.DirectorySourceEpoch
	Next     DirectoryUserInventoryDriftPageCursor
	Complete bool
}

// DirectoryUserInventoryDriftPageCursor retains opaque, in-process custody of
// the original inspection and native SCIM continuation. Only the issuing User
// service may continue it. It is not durable, a generation checkpoint, an Apply
// permission or a source observation that can be renewed. Keep the service and
// its borrowed owners alive, and do not serialize the cursor.
type DirectoryUserInventoryDriftPageCursor struct {
	custody *directoryUserInventoryPageCustody
	source  scimpostgres.DirectoryUserInventoryPageCursor
}

type directoryUserInventoryPageCustody struct {
	owner    *DirectoryGroupSyncService
	batch    sso.DirectoryDeltaBatch
	resolved directoryGroupResolution
	provider directoryRoleProviderAuthority
}

// ObserveInventoryDriftPage starts an opt-in preview of a running Apply or
// dry-run generation using the existing independent inventory-inspection
// permission. Request.Budget bounds this page, not the whole source. Install
// SCIM's DirectorySourceEpochMigrationSource first. Existing complete-inventory
// callers are unchanged. No writes, generation progress or Group mapping occur.
//
// Two reads of only the selected page bracket two exact attribution passes.
// Current inspection permission, provider, generation, source and authorization
// epoch are checked within the original admission deadline. These observations
// are not a transaction spanning the SCIM, SSO and organization owners.
func (s *DirectoryUserSyncService) ObserveInventoryDriftPage(ctx context.Context, request DirectoryUserInventoryDriftRequest) (out DirectoryUserInventoryDriftPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryUserInventoryDriftPage{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || ctx == nil || !providerID(string(request.ProviderID)) || request.MappingVersion == 0 ||
		request.PredecessorCheckpoint == ([32]byte{}) || !validDirectoryUserInventoryPageBudget(request.Budget) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	inspector := *s.core
	inspector.applyAction = directoryUserInventoryDriftAction
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	batch, resolved, err := inspector.resolveOpaqueBatch(ctx, request.GenerationID, sso.DirectoryDeltaBatch{
		TenantID: inspector.scope.TenantID, OrganizationID: inspector.scope.OrganizationID, ConnectionID: inspector.scope.ConnectionID,
		ProviderID: request.ProviderID, MappingVersion: request.MappingVersion, PredecessorCheckpoint: request.PredecessorCheckpoint,
	})
	if err != nil {
		return out, err
	}
	generation := resolved.stored.current
	if generation.State != DirectorySyncRunning || generation.Checkpoint != batch.PredecessorCheckpoint ||
		generation.Mode != DirectorySyncApply && generation.Mode != DirectorySyncDryRun {
		return out, sso.ErrDirectoryReconciliation
	}
	ctx, finish := context.WithDeadline(ctx, resolved.admission.validUntil)
	defer finish()
	provider, err := inspector.readDirectoryDriftProvider(ctx, generation)
	if err != nil {
		return out, err
	}
	custody := directoryUserInventoryPageCustody{owner: s.core, batch: batch, resolved: resolved, provider: provider}
	return inspector.observeDirectoryUserInventoryPage(ctx, custody, scimpostgres.DirectoryUserInventoryPageCursor{}, request.Budget)
}

// ContinueInventoryDriftPage previews the successor of a previously issued
// cursor using its original generation, checkpoint, source, permission epoch
// and earliest deadline. It does not resolve a new admission from current
// state. Zero, foreign, changed or expired custody returns no page or successor.
// Retrying a cursor is read-only and does not consume or advance it.
func (s *DirectoryUserSyncService) ContinueInventoryDriftPage(ctx context.Context, cursor DirectoryUserInventoryDriftPageCursor, budget scim.SnapshotBudget) (out DirectoryUserInventoryDriftPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryUserInventoryDriftPage{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || ctx == nil || !validDirectoryUserInventoryPageBudget(budget) {
		return out, sso.ErrInvalidInput
	}
	if cursor.custody == nil || cursor.custody.owner != s.core || cursor.source == (scimpostgres.DirectoryUserInventoryPageCursor{}) {
		return out, sso.ErrForbidden
	}
	inspector := *s.core
	inspector.applyAction = directoryUserInventoryDriftAction
	custody := *cursor.custody
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	if err := inspector.recheckDirectoryUserInventoryPagePermission(ctx, &custody); err != nil {
		return out, err
	}
	return inspector.observeDirectoryUserInventoryPage(ctx, custody, cursor.source, budget)
}

func validDirectoryUserInventoryPageBudget(budget scim.SnapshotBudget) bool {
	return budget.Resources >= 1 && budget.Resources <= maximumDirectoryGroupDriftBatch && budget.Bytes > 0
}

func (s *DirectoryGroupSyncService) observeDirectoryUserInventoryPage(ctx context.Context, custody directoryUserInventoryPageCustody, cursor scimpostgres.DirectoryUserInventoryPageCursor, budget scim.SnapshotBudget) (DirectoryUserInventoryDriftPage, error) {
	readPage := func(ctx context.Context) (scimpostgres.DirectoryUserInventoryPage, error) {
		if cursor == (scimpostgres.DirectoryUserInventoryPageCursor{}) {
			return s.config.Source.ReadDirectoryUserInventoryPage(ctx, custody.resolved.admission.source, budget)
		}
		return s.config.Source.ContinueDirectoryUserInventoryPage(ctx, cursor, budget)
	}
	return s.observeDirectoryUserInventoryPageSelection(ctx, custody, readPage)
}

func (s *DirectoryGroupSyncService) observeDirectoryUserInventoryPageSelection(ctx context.Context, custody directoryUserInventoryPageCustody, readPage func(context.Context) (scimpostgres.DirectoryUserInventoryPage, error)) (DirectoryUserInventoryDriftPage, error) {
	var zero DirectoryUserInventoryDriftPage
	ctx, cancel := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer cancel()
	first, err := readPage(ctx)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	local, err := s.readDirectoryUserInventoryAttribution(ctx, custody.batch, first.Users)
	if err != nil {
		return zero, err
	}
	currentLocal, err := s.readDirectoryUserInventoryAttribution(ctx, custody.batch, first.Users)
	if err != nil {
		return zero, err
	}
	if !slices.Equal(local, currentLocal) {
		return zero, sso.ErrDirectoryReconciliation
	}
	if err := s.recheckDirectoryUserInventoryPagePermission(ctx, &custody); err != nil {
		return zero, err
	}
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	// Repeat the same bounded selection, not the entire source or the next
	// page. SCIM's live epoch fence detects even a change outside this page.
	current, err := readPage(ctx)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if current.Epoch != first.Epoch || current.Complete != first.Complete || current.Next != first.Next || !slices.Equal(current.Users, first.Users) {
		return zero, sso.ErrDirectoryReconciliation
	}
	if err := s.recheckDirectoryUserInventoryPagePermission(ctx, &custody); err != nil {
		return zero, err
	}
	if current.Epoch != (scimpostgres.DirectorySourceEpoch{}) {
		if custody.resolved.admission.source != (scimpostgres.DirectorySourceObservation{}) {
			epoch, err := s.config.Source.ReadDirectorySourceEpoch(ctx, custody.resolved.admission.source)
			if err != nil {
				return zero, providerError(ctx, err)
			}
			if epoch != current.Epoch {
				return zero, sso.ErrDirectoryReconciliation
			}
		} else {
			// SCIM alone restores its private source observation. There is no
			// public scalar epoch reader for sealed continuation, so repeat
			// only this bounded native selection for the post-planning fence.
			fenced, err := readPage(ctx)
			if err != nil {
				return zero, providerError(ctx, err)
			}
			if fenced.Epoch != current.Epoch || fenced.Complete != current.Complete || fenced.Next != current.Next || !slices.Equal(fenced.Users, current.Users) {
				return zero, sso.ErrDirectoryReconciliation
			}
		}
	}
	if err := s.recheckDirectoryDrift(ctx, custody.batch, custody.resolved, custody.provider); err != nil {
		return zero, err
	}
	if current.Epoch == (scimpostgres.DirectorySourceEpoch{}) {
		return zero, nil
	}
	out := DirectoryUserInventoryDriftPage{Users: classifyDirectoryUserInventoryDrift(current.Users, local), Epoch: current.Epoch, Complete: current.Complete}
	if !current.Complete {
		out.Next = DirectoryUserInventoryDriftPageCursor{custody: &custody, source: current.Next}
	}
	return out, nil
}

func (s *DirectoryGroupSyncService) recheckDirectoryUserInventoryPagePermission(ctx context.Context, custody *directoryUserInventoryPageCustody) error {
	if err := s.recheckDirectoryDrift(ctx, custody.batch, custody.resolved, custody.provider); err != nil {
		return err
	}
	admission := &custody.resolved.admission
	decision := s.applyDecision(s.scope.Clock.Now().UTC(), custody.resolved.stored.current.ID, custody.batch, admission.bindings.ActorID)
	evidence, err := s.config.ApplyAuthorization.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), admission.epoch)
	if err != nil {
		return providerError(ctx, err)
	}
	if !reflect.DeepEqual(evidence.Context, decision) || evidence.Decision.Outcome != authorization.Allow ||
		evidence.Decision.Revision != decision.PolicyRevision || evidence.ActorAuthorizationVersion != admission.epoch {
		return sso.ErrForbidden
	}
	// Fresh permission can narrow the original deadline, never extend it.
	if evidence.ValidUntil.Before(admission.validUntil) {
		admission.validUntil = evidence.ValidUntil
	}
	if !s.scope.Clock.Now().Before(admission.validUntil) {
		return sso.ErrForbidden
	}
	return ctx.Err()
}

func (DirectoryUserInventoryDriftPage) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryUserInventoryDriftPage(redacted)")
}

func (DirectoryUserInventoryDriftPage) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDriftPage) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDriftPageCursor) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryUserInventoryDriftPageCursor(redacted)")
}

func (DirectoryUserInventoryDriftPageCursor) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDriftPageCursor) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
