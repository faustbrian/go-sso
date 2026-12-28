package postgres

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

const directoryMixedApplyAction = "identity.sso.directory-sync-apply-mixed"

// DirectorySyncMixedConfig explicitly opts the configured directory service
// account into ordered User, Group and custom-role children. ApplyAuthorization
// must allow the mixed generation action; Authorization separately owns exact
// child admission and receipt recovery. Capacity applies to effective members.
type DirectorySyncMixedConfig struct {
	Source             *scimpostgres.GroupsService
	Mapping            scimorganization.DirectoryMixedMapper
	Authorization      authorization.Service
	ApplyAuthorization DirectorySyncGroupAuthorization
	AuthorityNamespace string
	MaximumMembers     uint64
	MaximumPerUser     uint64
}

// DirectoryMixedSyncService borrows the native generation and original child
// owners for a mixed batch. It creates no workers, routes or replay store.
type DirectoryMixedSyncService struct {
	core    *DirectoryGroupSyncService
	mapping scimorganization.DirectoryMixedMapper
	limits  directoryUserCapacity
	custody *directoryMixedCustody
	// Set only on the private copy that resumes authenticated discovered work.
	discoveredWithdrawal bool
	// Selected only by fresh discovery or an authenticated pending commitment.
	activeRoleWithdrawal bool
	// Selected by paged discovery or its separately tagged sealed original.
	activeGroupWithdrawal bool
}

// DirectoryMixedApplyRequest binds the original typed delta order to an opaque
// generation and predecessor. Keep the exact input and child IDs for retries.
// The caller must not mutate Deltas concurrently with ApplyGeneration.
type DirectoryMixedApplyRequest DirectoryGroupApplyRequest

// NewDirectoryMixedSyncService borrows the configured source, primary and
// concurrent-safe authorizers. Install both native membership/role histories as
// selected, plus the directory membership successor history, before enabling
// this service. A role with a following child requires the role successor expansion.
// Construction performs no IO or authorization calls.
func NewDirectoryMixedSyncService(pool *database.Pool, scope DirectoryGroupSyncConfig, c DirectorySyncMixedConfig) (*DirectoryMixedSyncService, error) {
	if c.Mapping == (scimorganization.DirectoryMixedMapper{}) || c.MaximumMembers == 0 || c.MaximumPerUser == 0 {
		return nil, sso.ErrInvalidInput
	}
	core, err := NewDirectoryGroupSyncService(pool, scope, DirectorySyncGroupEdgesConfig{
		Source: c.Source, Authorization: c.Authorization, ApplyAuthorization: c.ApplyAuthorization, AuthorityNamespace: c.AuthorityNamespace,
	})
	if err != nil {
		return nil, err
	}
	core.applyAction = directoryMixedApplyAction
	return &DirectoryMixedSyncService{core: core, mapping: c.Mapping, limits: directoryUserCapacity{members: c.MaximumMembers, perUser: c.MaximumPerUser}}, nil
}

// WithMixedChildren selects mixed work for the existing exact native generation
// scope. The administration session does not authorize the directory actor.
func (s *DirectorySyncService) WithMixedChildren(c DirectorySyncMixedConfig) (*DirectoryMixedSyncService, error) {
	if s == nil || s.provider == nil {
		return nil, sso.ErrInvalidInput
	}
	p := s.provider
	return NewDirectoryMixedSyncService(p.pool, DirectoryGroupSyncConfig{
		TenantID: p.authentication.TenantID, OrganizationID: organization.ID(p.updateOrganization), ConnectionID: s.connection,
		Clock: p.config.Clock, MaximumDuration: p.config.MaximumDuration, PolicyID: p.config.PolicyID, PolicyVersion: p.config.PolicyVersion,
		Coordinator: p.config.Coordinator,
	}, c)
}

// ApplyGeneration executes the exact mapped order under the original bounded
// source and service-account evidence. A resumed batch recovers original
// child receipts and verifies its committed User and role transitions before
// new effects.
// No unresolved prefix can advance the generation checkpoint. Cancellation
// permits receipt reconciliation but no new grant.
func (s *DirectoryMixedSyncService) ApplyGeneration(ctx context.Context, r DirectoryMixedApplyRequest) (out sso.DirectoryApplyResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = sso.DirectoryApplyResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.core == nil || ctx == nil || !providerID(string(r.ProviderID)) || r.MappingVersion == 0 ||
		r.PredecessorCheckpoint == ([32]byte{}) || len(r.Deltas) == 0 {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	core := s.core
	ctx, cancel := context.WithTimeout(ctx, core.scope.MaximumDuration)
	defer cancel()
	batch, resolved, err := core.resolveOpaqueBatch(ctx, r.GenerationID, sso.DirectoryDeltaBatch{
		TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ConnectionID: core.scope.ConnectionID,
		ProviderID: r.ProviderID, MappingVersion: r.MappingVersion, PredecessorCheckpoint: r.PredecessorCheckpoint, Deltas: r.Deltas,
	})
	if err != nil {
		return out, err
	}
	mapped, err := s.mapping.MapDirectoryMixedDelta(batch)
	if err != nil {
		return out, sso.ErrForbidden
	}
	base, err := core.prepareProfileBatch(ctx, r.GenerationID, mapped.Source, &resolved, len(mapped.Children) == 1, func(commitment [32]byte) [32]byte {
		return s.mixedBatchCommitment(commitment, mapped.Children, nil)
	})
	if err != nil {
		return out, err
	}
	if s.custody != nil && base.generation.State == DirectorySyncRunning && base.generation.Checkpoint == batch.PredecessorCheckpoint {
		base.pendingOriginal, err = s.custody.seal(ctx, base, r)
		if err != nil {
			return out, err
		}
		defer clear(base.pendingOriginal)
	}
	if s.discoveredWithdrawal && (base.generation.State == DirectorySyncReconciling || base.generation.State == DirectorySyncCanceling) && len(mapped.Children) == 1 {
		if isDiscoveredWithdrawalIntent(mapped.Children[0]) {
			base.pendingOriginal, err = s.readDiscoveredWithdrawalOriginal(ctx, base)
			if err != nil {
				return out, err
			}
			defer clear(base.pendingOriginal)
		}
	}
	receipts, stopped, err := s.execute(ctx, base, mapped.Children)
	return finishDirectoryMixed(ctx, base, receipts, stopped, err)
}

func (s *DirectoryMixedSyncService) mixedBatchCommitment(commitment [32]byte, children []scimorganization.DirectoryMixedIntent,
	page *directorySourcePassSettlementProposal) [32]byte {
	commitment = directoryMixedCommitment(commitment, children)
	switch {
	case s.activeGroupWithdrawal:
		commitment = directoryDiscoveredGroupWithdrawalCommitment(commitment)
	case s.activeRoleWithdrawal:
		commitment = directoryDiscoveredRoleWithdrawalCommitment(commitment)
	}
	return bindDirectoryMixedSourcePass(commitment, page)
}

func (s *DirectoryMixedSyncService) execute(ctx context.Context, base *directorySyncChild, children []scimorganization.DirectoryMixedIntent) ([]sso.Completion, bool, error) {
	return s.executeChildren(ctx, base, children, nil, nil)
}

// Only an authenticated selected-page original can collect the native owner
// chain for cursor rewrapping. The hold and original wire remain fenced by the
// same child Work; collecting receipts does not admit or renew source authority.
func (s *DirectoryMixedSyncService) executeSourcePassChildren(ctx context.Context, base *directorySyncChild,
	children []scimorganization.DirectoryMixedIntent, custody scimpostgres.DirectorySourcePassAdvanceCustody,
	epoch scimpostgres.DirectorySourceEpoch) ([]sso.Completion, bool, []organizationpg.DirectorySourceCommittedChild, error) {
	if s == nil || s.core == nil || ctx == nil || base == nil || base.service != s.core || base.sourcePassHold == nil ||
		base.sourcePassHold.originalVersion == 0 || base.commitment == ([32]byte{}) || len(base.pendingOriginal) == 0 ||
		len(base.pendingOriginal) > directoryMixedOriginalWireMaximum || len(children) == 0 || len(children) != len(base.batch.Deltas) ||
		!validDirectorySourcePassFrontier(base.sourcePassHold.before, s.core.scope.Clock.Now()) {
		return nil, false, nil, sso.ErrDirectoryReconciliation
	}
	if epoch.Scope != base.admission.bindings.Scope || epoch.ConnectionVersion != base.sourcePassHold.before.connectionVersion ||
		epoch.Revision != base.sourcePassHold.before.epoch {
		return nil, false, nil, sso.ErrDirectoryReconciliation
	}
	restorePrefix := func(prefix []organizationpg.DirectorySourceCommittedChild) (scimpostgres.DirectorySourceObservation, error) {
		return s.core.config.Source.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(ctx, custody, epoch, prefix)
	}
	var owners []organizationpg.DirectorySourceCommittedChild
	receipts, stopped, err := s.executeChildren(ctx, base, children, &owners, restorePrefix)
	if err != nil || stopped {
		return receipts, stopped, nil, err
	}
	return receipts, stopped, owners, nil
}

func (s *DirectoryMixedSyncService) executeChildren(ctx context.Context, base *directorySyncChild,
	children []scimorganization.DirectoryMixedIntent, owners *[]organizationpg.DirectorySourceCommittedChild,
	restorePrefix func([]organizationpg.DirectorySourceCommittedChild) (scimpostgres.DirectorySourceObservation, error)) ([]sso.Completion, bool, error) {
	recoveringPrefix := true
	var historical []organizationpg.DirectorySourceCommittedChild
	beforeNew := func(child *directorySyncChild) error {
		if !base.mayDisclose() {
			return sso.ErrForbidden
		}
		if recoveringPrefix && len(historical) != 0 && restorePrefix != nil {
			advanced, err := restorePrefix(historical)
			if err != nil {
				return sso.ErrDirectoryReconciliation
			}
			bindings, err := advanced.Bindings()
			if err != nil || bindings != base.admission.bindings {
				return sso.ErrDirectoryReconciliation
			}
			// The absent child's dependent owner reads happen after this callback.
			// Keep its already prepared identity, authorization epoch and cutoff;
			// only native authenticated Organization successor authority changes.
			base.admission.source, base.admission.bindings = advanced, bindings
			child.admission.source, child.admission.bindings = advanced, bindings
		}
		if s.discoveredWithdrawal && len(children) == 1 {
			if user, ok := children[0].User(); ok {
				observed, err := s.core.readDirectoryUserSource(ctx, base.admission.source, scimpostgres.DirectoryUserTarget{ResourceID: user.ResourceID, UserID: user.UserID})
				if err != nil || !matchesDirectoryUserObservation(user, observed) {
					return sso.ErrDirectoryReconciliation
				}
			}
			if member, ok := children[0].Membership(); ok {
				if err := s.recheckDiscoveredGroupWithdrawalChildProfile(ctx, base, member, child.inactiveUserGroupWithdrawal); err != nil {
					return err
				}
			}
			if role, ok := children[0].Role(); ok {
				if err := s.recheckDiscoveredGroupWithdrawalChildProfile(ctx, base, role.Membership, child.inactiveUserRoleWithdrawal); err != nil {
					return err
				}
			}
		}
		if recoveringPrefix && len(historical) != 0 && restorePrefix == nil {
			if err := s.core.config.Source.ValidateDirectorySourceSuccessorPrefix(ctx, base.admission.source, historical); err != nil {
				return sso.ErrDirectoryReconciliation
			}
		}
		recoveringPrefix = false
		if !base.mayDisclose() {
			return sso.ErrForbidden
		}
		return nil
	}
	return executeDirectoryChildSequence(base, len(children), func(i int) (sso.Completion, bool, error) {
		hasSuffix := i+1 < len(children)
		child, err := s.prepare(base, children[i], hasSuffix)
		if err != nil {
			return sso.Completion{}, false, err
		}
		if owners != nil && child.role != nil {
			// SCIM cursor recovery consumes every User/role owner transition,
			// including a terminal role; ordinary mixed callers keep role-last
			// recording disabled through prepare's existing hasSuffix rule.
			child.recordOwnerSuccessor = true
		}
		receipt, absent, err := child.executeOriginalAfter(ctx, func() error { return beforeNew(child) })
		if absent && err == nil && s.discoveredWithdrawal && len(children) == 1 && base.generation.State == DirectorySyncCanceling &&
			child.isDiscoveredWithdrawalChild() && len(child.pendingOriginal) != 0 {
			if err := child.settleUnstartedDiscoveredWithdrawal(ctx); err != nil {
				return receipt, false, err
			}
		}
		changesOwner := child.user != nil || child.role != nil
		if err != nil || absent || !changesOwner || receipt.Outcome != identity.CommitOutcomeCommitted {
			return receipt, absent, err
		}
		var owner organizationpg.DirectorySourceCommittedChild
		if recoveringPrefix || owners != nil {
			var err error
			owner, err = child.committedOwnerChild(receipt)
			if err != nil {
				return receipt, false, sso.ErrDirectoryReconciliation
			}
		}
		if recoveringPrefix {
			historical = append(historical, owner)
		} else if hasSuffix {
			advanced, err := s.advanceSource(ctx, base.admission.source, child, receipt)
			if err != nil {
				return receipt, false, sso.ErrDirectoryReconciliation
			}
			base.admission.source = advanced
		}
		if owners != nil {
			*owners = append(*owners, owner)
		}
		return receipt, false, nil
	})
}

func (p *directorySyncChild) committedOwnerChild(receipt sso.Completion) (organizationpg.DirectorySourceCommittedChild, error) {
	if p.user != nil {
		return organizationpg.NewDirectoryMembershipCommittedChild(p.user.source, receipt)
	}
	return organizationpg.NewDirectoryTeamRoleCommittedChild(p.role.source, receipt)
}

func (s *DirectoryMixedSyncService) advanceSource(ctx context.Context, original scimpostgres.DirectorySourceObservation, child *directorySyncChild, receipt sso.Completion) (scimpostgres.DirectorySourceObservation, error) {
	source := s.core.config.Source
	if child.user != nil {
		return source.AdvanceDirectorySourceAfterUserCommit(ctx, original, child.user.evidence.ResourceID, receipt)
	}
	return source.AdvanceDirectorySourceAfterRoleCommit(ctx, original, child.role.source, receipt)
}

func (s *DirectoryMixedSyncService) prepare(base *directorySyncChild, intent scimorganization.DirectoryMixedIntent, hasSuffix bool) (*directorySyncChild, error) {
	if user, ok := intent.User(); ok {
		child, err := base.prepareUser(user, s.limits)
		if err != nil {
			return nil, err
		}
		child.recordOwnerSuccessor = true
		return child, nil
	}
	if role, ok := intent.Role(); ok {
		child, err := base.prepareRole(role)
		if err != nil {
			return nil, err
		}
		// No child can consume a terminal role's successor. Keeping it unset
		// preserves the existing role-last profile on its installed history.
		child.recordOwnerSuccessor = hasSuffix
		child.activeRoleWithdrawal = s.activeRoleWithdrawal
		if s.activeGroupWithdrawal && base.sourcePassHold != nil {
			profile, err := base.requireRetainedRoleInactiveUserWithdrawal(role)
			if err != nil {
				return nil, err
			}
			child.inactiveUserRoleWithdrawal = profile
		}
		return child, nil
	}
	if group, ok := intent.Membership(); ok {
		child, err := base.prepareChild(group)
		if err != nil {
			return nil, err
		}
		child.activeGroupWithdrawal = s.activeGroupWithdrawal
		if s.activeGroupWithdrawal && base.sourcePassHold != nil {
			profile, err := base.retainedInactiveUserWithdrawal(group)
			if err != nil {
				return nil, err
			}
			child.activeGroupWithdrawal = profile == directoryNoInactiveUserWithdrawal
			child.inactiveUserGroupWithdrawal = profile
		}
		return child, nil
	}
	return nil, sso.ErrInvalidInput
}

func finishDirectoryMixed(ctx context.Context, base *directorySyncChild, receipts []sso.Completion, stopped bool, executionErr error) (sso.DirectoryApplyResult, error) {
	var zero sso.DirectoryApplyResult
	if len(receipts) == 0 {
		if executionErr != nil {
			return zero, executionErr
		}
		return zero, sso.ErrDirectoryReconciliation
	}
	var result sso.DirectoryApplyResult
	var err error
	if len(receipts) < len(base.batch.Deltas) {
		result, err = sso.NewDirectoryReconciliationResult(base.batch, receipts)
	} else {
		result, err = sso.NewDirectoryApplyResult(base.batch, receipts)
	}
	if err != nil {
		return zero, sso.ErrDirectoryReconciliation
	}
	if !base.mayDisclose() {
		return zero, sso.ErrForbidden
	}
	if result.Checkpoint == ([32]byte{}) {
		if stopped {
			if err := base.settleStopped(ctx); err != nil {
				if !base.mayDisclose() {
					return zero, sso.ErrForbidden
				}
				return result, err
			}
			if !base.mayDisclose() {
				return zero, sso.ErrForbidden
			}
		}
		if executionErr == nil {
			executionErr = sso.ErrDirectoryReconciliation
		}
		return result, executionErr
	}
	if executionErr != nil {
		return zero, executionErr
	}
	if err := base.settle(ctx, result); err != nil {
		return zero, err
	}
	if !base.mayDisclose() {
		return zero, sso.ErrForbidden
	}
	return result, nil
}

func (DirectorySyncMixedConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectorySyncMixedConfig(redacted)")
}
func (DirectoryMixedSyncService) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryMixedSyncService(redacted)")
}
func (DirectoryMixedApplyRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryMixedApplyRequest(redacted)")
}
func (DirectorySyncMixedConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectorySyncMixedConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedSyncService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedSyncService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedApplyRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedApplyRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
