package postgres

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

const directoryUserInventoryDriftAction = "identity.sso.directory-sync-inspect-user-inventory-drift"

// DirectoryUserInventoryDriftRequest selects an exact running Apply or dry-run
// generation and its current checkpoint, not a set of caller-known User IDs.
// Budget.Resources must be 1..128 and Budget.Bytes must be positive; both must
// also fit the SCIM source's configured snapshot limits. Resources counts all
// retained User rows, including tombstones. Bytes counts their stored Resource
// JSON before decoding, as specified by scim.SnapshotBudget. No cursor advances.
type DirectoryUserInventoryDriftRequest struct {
	GenerationID          identity.CommandID
	ProviderID            sso.ProviderID
	MappingVersion        uint64
	PredecessorCheckpoint [32]byte
	Budget                scim.SnapshotBudget
}

// DirectoryUserInventoryDriftEntry preserves the exact native resource, local
// identity, state and revisions beside the existing User drift classification.
// A conflict from unproven activity exposes no local attribution. The entry is
// not a command, permission, collection revision or instruction to deprovision.
// Formatting is redacted and JSON serialization fails closed.
type DirectoryUserInventoryDriftEntry struct {
	Source scimpostgres.DirectoryUserInventoryEntry
	Drift  DirectoryUserDrift
}

// DirectoryUserInventoryDrift contains a complete, resource-ID-ordered report.
// Complete=false with nil Users means the source budget was exceeded, never an
// empty source or a usable prefix. An error returns the zero result. Complete
// empty reports do not establish deletion, grant withdrawal or reconciliation
// acceptance. This bounded observation must not be cached as authority.
// Formatting is redacted and JSON serialization fails closed.
type DirectoryUserInventoryDrift struct {
	Users    []DirectoryUserInventoryDriftEntry
	Complete bool
}

// ObserveInventoryDrift discovers and classifies every retained User in one
// bounded configured-source inventory. The source service account requires
// identity.sso.directory-sync-inspect-user-inventory-drift through the existing
// ApplyAuthorization owner. Target-known inspection or Apply permission is not
// enough. No human session, proposed delta or configured target mapping is used.
//
// The original source and policy deadlines bound both complete SCIM inventory
// snapshots and two exact organization-attribution passes. Changes return no
// report. Unproven source activity skips attribution entirely. Over-budget also
// requires fresh source and final provider/generation/authorization checks.
// This performs no writes, repair, generation finish or checkpoint advancement;
// it supplies neither a cross-owner transaction nor a collection revision.
func (s *DirectoryUserSyncService) ObserveInventoryDrift(ctx context.Context, request DirectoryUserInventoryDriftRequest) (out DirectoryUserInventoryDrift, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryUserInventoryDrift{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || ctx == nil || !providerID(string(request.ProviderID)) || request.MappingVersion == 0 ||
		request.PredecessorCheckpoint == ([32]byte{}) || request.Budget.Resources < 1 || request.Budget.Resources > maximumDirectoryGroupDriftBatch || request.Budget.Bytes < 1 {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	inspector := *s.core
	inspector.applyAction = directoryUserInventoryDriftAction
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	// The resolver authorizes the generation metadata before reading it; it
	// does not require or inspect delta rows. Do not invent a mapping command.
	batch, resolved, err := inspector.resolveOpaqueBatch(ctx, request.GenerationID, sso.DirectoryDeltaBatch{
		TenantID: inspector.scope.TenantID, OrganizationID: inspector.scope.OrganizationID, ConnectionID: inspector.scope.ConnectionID,
		ProviderID: request.ProviderID, MappingVersion: request.MappingVersion, PredecessorCheckpoint: request.PredecessorCheckpoint,
	})
	if err != nil {
		return out, err
	}
	generation, admission := resolved.stored.current, resolved.admission
	if generation.State != DirectorySyncRunning || generation.Checkpoint != batch.PredecessorCheckpoint ||
		generation.Mode != DirectorySyncApply && generation.Mode != DirectorySyncDryRun {
		return out, sso.ErrDirectoryReconciliation
	}
	ctx, finish := context.WithDeadline(ctx, admission.validUntil)
	defer finish()
	provider, err := inspector.readDirectoryDriftProvider(ctx, generation)
	if err != nil {
		return out, err
	}
	first, err := inspector.config.Source.ReadDirectoryUserInventory(ctx, admission.source, request.Budget)
	if err != nil {
		return out, providerError(ctx, err)
	}
	var local []organizationpg.DirectoryMembershipAttribution
	if first.Complete {
		local, err = inspector.readDirectoryUserInventoryAttribution(ctx, batch, first.Users)
		if err != nil {
			return out, err
		}
		current, err := inspector.readDirectoryUserInventoryAttribution(ctx, batch, first.Users)
		if err != nil {
			return out, err
		}
		if !slices.Equal(local, current) {
			return out, sso.ErrDirectoryReconciliation
		}
	}
	// Compare the entire inventory, including retained IDs, exact local mapping,
	// generation and command revisions. Re-reading only known IDs would miss a
	// resource inserted or deleted during the organization observations.
	current, err := inspector.config.Source.ReadDirectoryUserInventory(ctx, admission.source, request.Budget)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if current.Complete != first.Complete || !slices.Equal(current.Users, first.Users) {
		return out, sso.ErrDirectoryReconciliation
	}
	if err := inspector.recheckDirectoryDrift(ctx, batch, resolved, provider); err != nil {
		return out, err
	}
	if !current.Complete {
		return out, nil
	}
	return DirectoryUserInventoryDrift{Users: classifyDirectoryUserInventoryDrift(current.Users, local), Complete: true}, nil
}

func (s *DirectoryGroupSyncService) readDirectoryUserInventoryAttribution(ctx context.Context, batch sso.DirectoryDeltaBatch, users []scimpostgres.DirectoryUserInventoryEntry) ([]organizationpg.DirectoryMembershipAttribution, error) {
	local := make([]organizationpg.DirectoryMembershipAttribution, len(users))
	for i, entry := range users {
		if entry.State == 0 {
			continue
		}
		source := organizationpg.DirectoryMembershipSource{
			TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: organization.ID(batch.ProviderID),
			ConnectionID: organization.ID(batch.ConnectionID), ResourceID: organization.ID(entry.ResourceID), UserID: entry.UserID,
		}
		observed, err := s.organizations.ObserveDirectoryMembershipAttribution(ctx, source)
		if err != nil {
			return nil, providerError(ctx, err)
		}
		local[i] = observed
	}
	return local, nil
}

func classifyDirectoryUserInventoryDrift(users []scimpostgres.DirectoryUserInventoryEntry, local []organizationpg.DirectoryMembershipAttribution) []DirectoryUserInventoryDriftEntry {
	reports := make([]DirectoryUserInventoryDriftEntry, len(users))
	for i, entry := range users {
		source := scimpostgres.DirectoryUserObservation{State: entry.State, Revision: entry.Revision}
		reports[i] = DirectoryUserInventoryDriftEntry{Source: entry, Drift: classifyDirectoryUserDrift(source, local[i])}
	}
	return reports
}

func (DirectoryUserInventoryDriftRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryUserInventoryDriftRequest(redacted)")
}

func (DirectoryUserInventoryDriftRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryUserInventoryDriftRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDriftEntry) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryUserInventoryDriftEntry(redacted)")
}

func (DirectoryUserInventoryDriftEntry) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryUserInventoryDriftEntry) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDrift) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryUserInventoryDrift(redacted)")
}

func (DirectoryUserInventoryDrift) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryUserInventoryDrift) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
