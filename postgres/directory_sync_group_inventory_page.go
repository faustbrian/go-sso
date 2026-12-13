package postgres

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// DirectoryGroupInventoryDriftPageBudget bounds the selected Group page, the
// required User lookup, and all direct User references before mapping
// or local reads. MaximumEdges must be 1..128. Snapshot budgets must be positive
// and fit the native source's configured limits. A User population above
// UserBudget remains unsupported on the legacy profile. WithTargetedGroupPreview
// bounds only the distinct direct User IDs in this page. Neither profile issues
// attribution, a report or a successor when its selection exceeds the budget.
type DirectoryGroupInventoryDriftPageBudget struct {
	GroupBudget  scim.SnapshotBudget
	UserBudget   scim.SnapshotBudget
	MaximumEdges int
}

// DirectoryGroupInventoryDriftPage previews positive direct User references in
// one native Group page. Native Group order and direct member order are retained.
// Nested Groups and tombstones are omitted, never flattened or interpreted as
// removal. Complete exhausts only that Group traversal at Epoch, not the SSO
// generation, reverse/role reconciliation or an Apply policy. A full-capacity
// last page may require an empty final read. Any source/User/candidate overflow
// returns zero with no prefix or successor; errors also return zero.
type DirectoryGroupInventoryDriftPage struct {
	Memberships []DirectoryGroupInventoryDriftEntry
	Epoch       scimpostgres.DirectorySourceEpoch
	Next        DirectoryGroupInventoryDriftPageCursor
	Complete    bool
}

// DirectoryGroupInventoryDriftPageCursor retains opaque, in-process custody of
// the original inspection and native Group continuation. Only the issuing Group
// service may continue it. Keep that service and its borrowed owners alive. It
// is not durable, serializable, a generation checkpoint or Apply permission.
type DirectoryGroupInventoryDriftPageCursor struct {
	custody *directoryGroupInventoryPageCustody
	source  scimpostgres.DirectoryGroupInventoryPageCursor
}

type directoryGroupInventoryPageCustody struct {
	owner    *DirectoryGroupSyncService
	batch    sso.DirectoryDeltaBatch
	resolved directoryGroupResolution
	provider directoryRoleProviderAuthority
	reads    directoryGroupInventoryPreviewReads
}

// ObserveInventoryDriftPage starts an opt-in positive Group preview using the
// existing independent Group-inventory inspection permission. It retains the
// original running Apply/dry-run generation, checkpoint, principal and earliest
// deadline, and uses the published native Group epoch/keyset continuation.
// Install SCIM's DirectorySourceEpochMigrationSource first. Existing complete
// inventory callers are unchanged. No writes, Apply, new worker or journal occur.
//
// The legacy profile requires a complete bounded User inventory on every page.
// WithTargetedGroupPreview instead requires the complete distinct direct User
// selection at that page's exact epoch. Neither infers missing attribution.
// Two exact edge/local passes and repeated source observations reject changes
// without a report or successor. These observations are not a transaction
// spanning the owners.
func (s *DirectoryGroupSyncService) ObserveInventoryDriftPage(ctx context.Context, request DirectoryGroupInventoryDriftRequest) (out DirectoryGroupInventoryDriftPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryGroupInventoryDriftPage{}, sso.ErrUnavailable
		}
	}()
	budget := DirectoryGroupInventoryDriftPageBudget{GroupBudget: request.GroupBudget, UserBudget: request.UserBudget, MaximumEdges: request.MaximumEdges}
	if s == nil || s.pool == nil || ctx == nil || !providerID(string(request.ProviderID)) || request.MappingVersion == 0 || request.PredecessorCheckpoint == ([32]byte{}) || !validDirectoryGroupInventoryPageBudget(budget) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	inspector := *s
	inspector.applyAction = directoryGroupInventoryDriftAction
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	batch, resolved, err := inspector.resolveOpaqueBatch(ctx, request.GenerationID, sso.DirectoryDeltaBatch{
		TenantID: inspector.scope.TenantID, OrganizationID: inspector.scope.OrganizationID, ConnectionID: inspector.scope.ConnectionID,
		ProviderID: request.ProviderID, MappingVersion: request.MappingVersion, PredecessorCheckpoint: request.PredecessorCheckpoint})
	if err != nil {
		return out, err
	}
	generation := resolved.stored.current
	if generation.State != DirectorySyncRunning || generation.Checkpoint != batch.PredecessorCheckpoint || generation.Mode != DirectorySyncApply && generation.Mode != DirectorySyncDryRun {
		return out, sso.ErrDirectoryReconciliation
	}
	ctx, finish := context.WithDeadline(ctx, resolved.admission.validUntil)
	defer finish()
	provider, err := inspector.readDirectoryDriftProvider(ctx, generation)
	if err != nil {
		return out, err
	}
	custody := directoryGroupInventoryPageCustody{owner: s, batch: batch, resolved: resolved, provider: provider}
	return inspector.observeDirectoryGroupInventoryPage(ctx, custody, scimpostgres.DirectoryGroupInventoryPageCursor{}, budget)
}

// ContinueInventoryDriftPage previews only the issued native successor under
// the original SSO generation/checkpoint, source, permission epoch and deadline.
// It resolves no fresh admission and does not renew or consume the cursor.
// Missing, foreign, changed or expired custody returns no report or successor.
func (s *DirectoryGroupSyncService) ContinueInventoryDriftPage(ctx context.Context, cursor DirectoryGroupInventoryDriftPageCursor, budget DirectoryGroupInventoryDriftPageBudget) (out DirectoryGroupInventoryDriftPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryGroupInventoryDriftPage{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.pool == nil || ctx == nil || !validDirectoryGroupInventoryPageBudget(budget) {
		return out, sso.ErrInvalidInput
	}
	if cursor.custody == nil || cursor.custody.owner != s || cursor.source == (scimpostgres.DirectoryGroupInventoryPageCursor{}) {
		return out, sso.ErrForbidden
	}
	inspector := *s
	inspector.applyAction = directoryGroupInventoryDriftAction
	custody := *cursor.custody
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	if err := inspector.recheckDirectoryGroupInventoryPagePermission(ctx, &custody); err != nil {
		return out, err
	}
	return inspector.observeDirectoryGroupInventoryPage(ctx, custody, cursor.source, budget)
}

func validDirectoryGroupInventoryPageBudget(budget DirectoryGroupInventoryDriftPageBudget) bool {
	return budget.GroupBudget.Resources > 0 && budget.GroupBudget.Bytes > 0 && budget.UserBudget.Resources > 0 && budget.UserBudget.Bytes > 0 && budget.MaximumEdges >= 1 && budget.MaximumEdges <= maximumDirectoryGroupDriftBatch
}

type directoryGroupInventoryPageSource struct {
	page  scimpostgres.DirectoryGroupInventoryPage
	users scimpostgres.DirectoryUserInventory
	reads directoryGroupInventoryPreviewReads
}

// Both variants borrow their actual SCIM owner. The sealed variant exposes
// only these read methods, never an observation accepted by mutation Work.
type directoryGroupInventoryPreviewReads interface {
	ReadUserInventory(context.Context, scim.SnapshotBudget) (scimpostgres.DirectoryUserInventory, error)
	ReadUsersByResourceIDs(context.Context, []string, scim.SnapshotBudget) (scimpostgres.DirectoryUserInventory, error)
	ReadGroupEdgeStates(context.Context, []scimpostgres.DirectoryGroupRoleEdge) ([]scimpostgres.DirectoryGroupEdgeState, error)
	ReadSourceEpoch(context.Context) (scimpostgres.DirectorySourceEpoch, error)
}

type directoryGroupInventoryOriginalReads struct {
	owner    *scimpostgres.GroupsService
	original scimpostgres.DirectorySourceObservation
	epoch    scimpostgres.DirectorySourceEpoch
}

func (s directoryGroupInventoryOriginalReads) ReadUserInventory(ctx context.Context, budget scim.SnapshotBudget) (scimpostgres.DirectoryUserInventory, error) {
	return s.owner.ReadDirectoryUserInventory(ctx, s.original, budget)
}

func (s directoryGroupInventoryOriginalReads) ReadUsersByResourceIDs(ctx context.Context, ids []string, budget scim.SnapshotBudget) (scimpostgres.DirectoryUserInventory, error) {
	return s.owner.ReadDirectoryUsersByResourceIDs(ctx, s.original, s.epoch, ids, budget)
}

func (s directoryGroupInventoryOriginalReads) ReadGroupEdgeStates(ctx context.Context, edges []scimpostgres.DirectoryGroupRoleEdge) ([]scimpostgres.DirectoryGroupEdgeState, error) {
	return s.owner.ReadDirectoryGroupEdgeStates(ctx, s.original, edges)
}

func (s directoryGroupInventoryOriginalReads) ReadSourceEpoch(ctx context.Context) (scimpostgres.DirectorySourceEpoch, error) {
	return s.owner.ReadDirectorySourceEpoch(ctx, s.original)
}

func (s *DirectoryGroupSyncService) readDirectoryGroupInventoryPageSource(ctx context.Context, custody directoryGroupInventoryPageCustody, cursor scimpostgres.DirectoryGroupInventoryPageCursor, budget DirectoryGroupInventoryDriftPageBudget) (directoryGroupInventoryPageSource, error) {
	var page scimpostgres.DirectoryGroupInventoryPage
	var err error
	if cursor == (scimpostgres.DirectoryGroupInventoryPageCursor{}) {
		page, err = s.config.Source.ReadDirectoryGroupInventoryPage(ctx, custody.resolved.admission.source, budget.GroupBudget)
	} else {
		page, err = s.config.Source.ContinueDirectoryGroupInventoryPage(ctx, cursor, budget.GroupBudget)
	}
	if err != nil {
		return directoryGroupInventoryPageSource{}, providerError(ctx, err)
	}
	reads := custody.reads
	if reads == nil {
		reads = directoryGroupInventoryOriginalReads{owner: s.config.Source, original: custody.resolved.admission.source, epoch: page.Epoch}
	}
	users, err := s.readDirectoryGroupInventoryPageUsers(ctx, page, reads, budget)
	if err != nil {
		return directoryGroupInventoryPageSource{}, providerError(ctx, err)
	}
	return directoryGroupInventoryPageSource{page: page, users: users, reads: reads}, nil
}

func (s *DirectoryGroupSyncService) readDirectoryGroupInventoryPageUsers(ctx context.Context, page scimpostgres.DirectoryGroupInventoryPage, reads directoryGroupInventoryPreviewReads, budget DirectoryGroupInventoryDriftPageBudget) (scimpostgres.DirectoryUserInventory, error) {
	if !s.targetedGroupPreview {
		return reads.ReadUserInventory(ctx, budget.UserBudget)
	}
	if err := s.config.Source.ValidateDirectoryUserInventoryBudget(budget.UserBudget); err != nil {
		return scimpostgres.DirectoryUserInventory{}, err
	}
	if page.Epoch == (scimpostgres.DirectorySourceEpoch{}) {
		return scimpostgres.DirectoryUserInventory{}, nil
	}
	ids := make([]string, 0)
	seen := make(map[string]bool)
	edges := 0
	for _, group := range page.Groups {
		if group.Deleted {
			continue
		}
		for _, member := range group.Members {
			if member.Type != "User" {
				continue
			}
			// MaximumEdges bounds references, not lookup IDs: repeated Users in
			// distinct Groups still require separate mapping/local observations.
			edges++
			if edges > budget.MaximumEdges {
				return scimpostgres.DirectoryUserInventory{}, nil
			}
			if _, err := identity.ParseSubjectID(member.ResourceID); err != nil {
				return scimpostgres.DirectoryUserInventory{}, sso.ErrUnavailable
			}
			if !seen[member.ResourceID] {
				seen[member.ResourceID] = true
				ids = append(ids, member.ResourceID)
			}
		}
	}
	if len(ids) == 0 {
		// SCIM's selective reader requires a nonempty selection. The shared
		// preview pipeline still repeats the page and current source checks.
		return scimpostgres.DirectoryUserInventory{Complete: true}, nil
	}
	return reads.ReadUsersByResourceIDs(ctx, ids, budget.UserBudget)
}

func (s *DirectoryGroupSyncService) observeDirectoryGroupInventoryPage(ctx context.Context, custody directoryGroupInventoryPageCustody, cursor scimpostgres.DirectoryGroupInventoryPageCursor, budget DirectoryGroupInventoryDriftPageBudget) (DirectoryGroupInventoryDriftPage, error) {
	return s.observeDirectoryGroupInventoryPageSelection(ctx, custody, budget, func(ctx context.Context) (directoryGroupInventoryPageSource, error) {
		return s.readDirectoryGroupInventoryPageSource(ctx, custody, cursor, budget)
	})
}

func (s *DirectoryGroupSyncService) observeDirectoryGroupInventoryPageSelection(ctx context.Context, custody directoryGroupInventoryPageCustody, budget DirectoryGroupInventoryDriftPageBudget, readSource func(context.Context) (directoryGroupInventoryPageSource, error)) (DirectoryGroupInventoryDriftPage, error) {
	var zero DirectoryGroupInventoryDriftPage
	ctx, cancel := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer cancel()
	first, err := readSource(ctx)
	if err != nil {
		return zero, err
	}
	var plan directoryGroupInventoryPlan
	admitted := first.page.Epoch != (scimpostgres.DirectorySourceEpoch{}) && first.users.Complete
	if admitted {
		plan, admitted, err = planDirectoryGroupInventoryEntries(custody.batch, s.config.Mapping, first.page.Groups, first.users.Users, budget.MaximumEdges)
		if err != nil {
			return zero, err
		}
	}
	var observations []directoryGroupDriftObservation
	if admitted && len(plan.edges) > 0 {
		observations, err = s.readDirectoryGroupInventoryPageDrift(ctx, first.reads, plan)
		if err != nil {
			return zero, err
		}
		current, err := s.readDirectoryGroupInventoryPageDrift(ctx, first.reads, plan)
		if err != nil {
			return zero, err
		}
		if !slices.Equal(observations, current) {
			return zero, sso.ErrDirectoryReconciliation
		}
	}
	if err := s.recheckDirectoryGroupInventoryPagePermission(ctx, &custody); err != nil {
		return zero, err
	}
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	current, err := readSource(ctx)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(first.page, current.page) || !reflect.DeepEqual(first.users, current.users) {
		return zero, sso.ErrDirectoryReconciliation
	}
	if err := s.recheckDirectoryGroupInventoryPagePermission(ctx, &custody); err != nil {
		return zero, err
	}
	if current.page.Epoch != (scimpostgres.DirectorySourceEpoch{}) {
		epoch, err := current.reads.ReadSourceEpoch(ctx)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		if epoch != current.page.Epoch {
			return zero, sso.ErrDirectoryReconciliation
		}
	}
	if err := s.recheckDirectoryDrift(ctx, custody.batch, custody.resolved, custody.provider); err != nil {
		return zero, err
	}
	if !admitted {
		return zero, nil
	}
	for i, observed := range observations {
		if observed.source != scimorganization.DirectorySourceMembershipPresent && observed.source != scimorganization.DirectorySourceMembershipInactiveUser {
			return zero, sso.ErrDirectoryReconciliation
		}
		drift, err := scimorganization.ClassifyDirectoryMembershipDrift(observed.source, scimorganization.DirectoryLocalMembership{Observed: observed.local.observed, Attributed: observed.local.membership.Source, Local: observed.local.membership.Local})
		if err != nil {
			return zero, err
		}
		plan.entries[plan.indices[i]].Drift = drift
	}
	out := DirectoryGroupInventoryDriftPage{Memberships: plan.entries, Epoch: current.page.Epoch, Complete: current.page.Complete}
	if !current.page.Complete {
		custody.reads = current.reads
		out.Next = DirectoryGroupInventoryDriftPageCursor{custody: &custody, source: current.page.Next}
	}
	return out, nil
}

func (s *DirectoryGroupSyncService) readDirectoryGroupInventoryPageDrift(ctx context.Context, reads directoryGroupInventoryPreviewReads, plan directoryGroupInventoryPlan) ([]directoryGroupDriftObservation, error) {
	states, err := reads.ReadGroupEdgeStates(ctx, plan.edges)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if len(states) != len(plan.targets) {
		return nil, sso.ErrUnavailable
	}
	observations := make([]directoryGroupDriftObservation, len(states))
	for i, state := range states {
		source, err := directoryDriftSource(state)
		if err != nil {
			return nil, err
		}
		local, err := s.readDirectoryDriftProjection(ctx, plan.targets[i])
		if err != nil {
			return nil, err
		}
		observations[i] = directoryGroupDriftObservation{source: source, local: local}
	}
	return observations, nil
}

func (s *DirectoryGroupSyncService) recheckDirectoryGroupInventoryPagePermission(ctx context.Context, custody *directoryGroupInventoryPageCustody) error {
	if err := s.recheckDirectoryDrift(ctx, custody.batch, custody.resolved, custody.provider); err != nil {
		return err
	}
	admission := &custody.resolved.admission
	decision := s.applyDecision(s.scope.Clock.Now().UTC(), custody.resolved.stored.current.ID, custody.batch, admission.bindings.ActorID)
	evidence, err := s.config.ApplyAuthorization.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), admission.epoch)
	if err != nil {
		return providerError(ctx, err)
	}
	if !reflect.DeepEqual(evidence.Context, decision) || evidence.Decision.Outcome != authorization.Allow || evidence.Decision.Revision != decision.PolicyRevision || evidence.ActorAuthorizationVersion != admission.epoch {
		return sso.ErrForbidden
	}
	if evidence.ValidUntil.Before(admission.validUntil) {
		admission.validUntil = evidence.ValidUntil
	}
	if !s.scope.Clock.Now().Before(admission.validUntil) {
		return sso.ErrForbidden
	}
	return ctx.Err()
}

func (DirectoryGroupInventoryDriftPage) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDriftPage(redacted)")
}
func (DirectoryGroupInventoryDriftPage) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftPage) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftPageCursor) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDriftPageCursor(redacted)")
}
func (DirectoryGroupInventoryDriftPageCursor) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftPageCursor) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftPageBudget) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDriftPageBudget(redacted)")
}
func (DirectoryGroupInventoryDriftPageBudget) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftPageBudget) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
