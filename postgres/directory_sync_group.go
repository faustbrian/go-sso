package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const directoryApplyAction = "identity.sso.directory-sync-apply"

// DirectoryGroupSyncConfig binds direct Group Apply to a trusted deployment
// scope and the primary command policy. The scope selects an existing source;
// it does not authorize that source, create a generation, or carry a session.
type DirectoryGroupSyncConfig struct {
	TenantID        identity.TenantID
	OrganizationID  organization.ID
	ConnectionID    string
	Clock           clock.Clock
	MaximumDuration time.Duration
	PolicyID        string
	PolicyVersion   uint64
	Coordinator     kernel.CoordinatorConfig
}

// DirectorySyncGroupEdgesConfig opts the organization-bound native generation
// into the direct Group-to-User profile. Source and Mapping are existing owner
// responsibilities. ApplyAuthorization supplies the time-bounded sync
// decision; Authorization separately authorizes child admission observations
// and original child recovery through the kernel's distinct decision scopes.
// A configured SCIM source by itself cannot authorize synchronization.
type DirectorySyncGroupEdgesConfig struct {
	Source             *scimpostgres.GroupsService
	Mapping            scimorganization.DirectoryMapper
	Authorization      authorization.Service
	ApplyAuthorization DirectorySyncGroupAuthorization
	AuthorityNamespace string
}

// DirectorySyncGroupAuthorization observes the configured service account's
// exact synchronization decision. The deadline is the decision's earliest
// absolute expiry, not a lease that later checks can refresh. Its drift
// inspection action is separate from Apply and must be decided independently.
type DirectorySyncGroupAuthorization interface {
	ObserveDirectoryGroupAuthorization(context.Context, authorization.DecisionContext, uint64) (ProviderUpdateAuthorizationEvidence, error)
}

// DirectoryGroupSyncService applies mapped direct Group-to-User changes using
// the original stable child command. It owns no asynchronous workers or routes.
type DirectoryGroupSyncService struct {
	pool                   *database.Pool
	scope                  DirectoryGroupSyncConfig
	directory              *kernel.Repository
	organizations          *organizationpg.Repository
	config                 DirectorySyncGroupEdgesConfig
	authority              *authoritypg.AuthorityStore
	applyAction            authorization.Action
	memberSourceProvenance bool
	targetedGroupPreview   bool
	retainedGroupReplay    bool
}

// WithTargetedGroupPreview derives an independent Group service whose paged
// inventory previews read only the distinct canonical direct User IDs in the
// selected native Group page. Keep the existing source and policy owners alive;
// the returned service borrows them and is concurrent-safe when they are.
// Construction performs no I/O or authorization and grants no permission.
// Existing whole-inventory previews and Apply semantics are unchanged. Cursors
// belong to the derived owner, and sealed cursors cannot cross preview profiles.
func (s *DirectoryGroupSyncService) WithTargetedGroupPreview() (*DirectoryGroupSyncService, error) {
	if s == nil || s.directory == nil || s.organizations == nil || s.authority == nil {
		return nil, sso.ErrInvalidInput
	}
	preview, err := NewDirectoryGroupSyncService(s.pool, s.scope, s.config)
	if err != nil {
		return nil, err
	}
	preview.applyAction = s.applyAction
	preview.memberSourceProvenance = s.memberSourceProvenance
	preview.targetedGroupPreview = true
	return preview, nil
}

// WithGroupEdges explicitly selects exact source-team contributions. It
// borrows the source service and the primary; the caller retains both for the
// service's lifetime. It performs no writes or authorization callbacks.
func (s *DirectorySyncService) WithGroupEdges(c DirectorySyncGroupEdgesConfig) (*DirectoryGroupSyncService, error) {
	if s == nil || s.provider == nil {
		return nil, sso.ErrInvalidInput
	}
	p := s.provider
	return NewDirectoryGroupSyncService(p.pool, DirectoryGroupSyncConfig{
		TenantID: p.authentication.TenantID, OrganizationID: organization.ID(p.updateOrganization), ConnectionID: s.connection,
		Clock: p.config.Clock, MaximumDuration: p.config.MaximumDuration, PolicyID: p.config.PolicyID, PolicyVersion: p.config.PolicyVersion,
		Coordinator: p.config.Coordinator,
	}, c)
}

// NewDirectoryGroupSyncService selects direct Group Apply without a human
// session. The configured SCIM source identifies its service-account actor
// during Apply; both policy owners must authorize the original work. The
// caller retains the primary, source and concurrent-safe policy owners.
// Install the native generation, SCIM and organization team schemas before
// use. Construction performs no I/O and starts no workers or routes.
func NewDirectoryGroupSyncService(pool *database.Pool, scope DirectoryGroupSyncConfig, c DirectorySyncGroupEdgesConfig) (*DirectoryGroupSyncService, error) {
	if pool == nil || pool.Raw() == nil || scope.MaximumDuration <= 0 || scope.MaximumDuration > 5*time.Second ||
		!providerID(string(scope.TenantID)) || !providerID(string(scope.OrganizationID)) || !providerID(scope.ConnectionID) ||
		!providerID(scope.PolicyID) || scope.PolicyVersion == 0 || c.Source == nil || !providerID(c.AuthorityNamespace) {
		return nil, sso.ErrInvalidInput
	}
	for _, owner := range []any{scope.Clock, c.Authorization, c.ApplyAuthorization} {
		if owner == nil {
			return nil, sso.ErrInvalidInput
		}
		v := reflect.ValueOf(owner)
		switch v.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
			if v.IsNil() {
				return nil, sso.ErrInvalidInput
			}
		}
	}
	coordinator := &scope.Coordinator
	if coordinator.QueryPolicy == nil || coordinator.AdmissionPolicy == nil ||
		coordinator.QueryPolicy.PolicyVersion != scope.PolicyVersion || coordinator.AdmissionPolicy.PolicyVersion != scope.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	query, admission := *coordinator.QueryPolicy, *coordinator.AdmissionPolicy
	query.Authorization, admission.Authorization = c.Authorization, c.Authorization
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &admission
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: scope.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	// The system clock, not scope.Clock: go-organization's
	// NewDirectoryMembershipUpdate validates this repository's observations
	// against time.Now, and refuses one verified on a clock ahead of it.
	organizations, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: scope.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	authority, err := authoritypg.NewAuthorityStore(pool.Raw(), scope.MaximumDuration)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return &DirectoryGroupSyncService{pool: pool, scope: scope, directory: directory,
		organizations: organizations, config: c, authority: authority}, nil
}

func (DirectoryGroupSyncConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupSyncConfig(redacted)")
}

func (DirectoryGroupSyncConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupSyncConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectorySyncGroupEdgesConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectorySyncGroupEdgesConfig(redacted)")
}

func (DirectoryGroupSyncService) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupSyncService(redacted)")
}

func (DirectorySyncGroupEdgesConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectorySyncGroupEdgesConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryGroupSyncService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupSyncService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// DirectoryGroupApplyRequest identifies the same original bounded batch using
// its opaque generation ID rather than the stored sequence number. Keep the
// provider, mapping version, predecessor and original child IDs for retries.
// Do not mutate Deltas during ApplyGeneration.
type DirectoryGroupApplyRequest struct {
	GenerationID          identity.CommandID
	ProviderID            sso.ProviderID
	MappingVersion        uint64
	PredecessorCheckpoint [32]byte
	Deltas                []sso.DirectoryDelta
}

func (DirectoryGroupApplyRequest) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupApplyRequest(redacted)")
}

func (DirectoryGroupApplyRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupApplyRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ApplyGeneration binds the stored immutable sequence number for an opaque
// generation ID. Lookup alone does not authorize Apply. The original executor
// still checks current source, provider, generation, epoch and Work fences.
// No generation number or private snapshot is returned on lookup failure.
func (s *DirectoryGroupSyncService) ApplyGeneration(ctx context.Context, r DirectoryGroupApplyRequest) (out sso.DirectoryApplyResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = sso.DirectoryApplyResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.pool == nil || ctx == nil || !providerID(string(r.ProviderID)) || r.MappingVersion == 0 ||
		r.PredecessorCheckpoint == ([32]byte{}) || len(r.Deltas) == 0 {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.GenerationID)); err != nil {
		return sso.DirectoryApplyResult{}, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.scope.MaximumDuration)
	defer cancel()
	batch := sso.DirectoryDeltaBatch{
		TenantID: s.scope.TenantID, OrganizationID: s.scope.OrganizationID, ConnectionID: s.scope.ConnectionID,
		ProviderID: r.ProviderID, MappingVersion: r.MappingVersion,
		PredecessorCheckpoint: r.PredecessorCheckpoint, Deltas: r.Deltas,
	}
	// Source and service-account authorization must precede generation
	// observation. Carry that same evidence into Work without renewing it.
	batch, resolved, err := s.resolveOpaqueBatch(ctx, r.GenerationID, batch)
	if err != nil {
		return out, err
	}
	return s.apply(ctx, r.GenerationID, batch, &resolved)
}

func (s *DirectoryGroupSyncService) resolveOpaqueBatch(ctx context.Context, id identity.CommandID, batch sso.DirectoryDeltaBatch) (sso.DirectoryDeltaBatch, directoryGroupResolution, error) {
	resolved, err := s.resolveBatch(ctx, id, batch)
	if err != nil {
		return sso.DirectoryDeltaBatch{}, directoryGroupResolution{}, err
	}
	stored := resolved.stored.current
	if stored.Provider != batch.ProviderID || stored.MappingVersion != batch.MappingVersion {
		return sso.DirectoryDeltaBatch{}, directoryGroupResolution{}, sso.ErrForbidden
	}
	batch.Generation = stored.Number
	return batch, resolved, nil
}

// Apply executes a bounded, explicitly mapped batch in its original order.
// Retry unresolved work with the same generation, batch and command IDs.
// An observed prefix is not a settled cursor. After cancellation, the exact
// held batch may be reconciled but no further grant writes are admitted.
func (s *DirectoryGroupSyncService) Apply(ctx context.Context, generation identity.CommandID, batch sso.DirectoryDeltaBatch) (sso.DirectoryApplyResult, error) {
	return s.apply(ctx, generation, batch, nil)
}

func (s *DirectoryGroupSyncService) apply(ctx context.Context, generation identity.CommandID, batch sso.DirectoryDeltaBatch, resolved *directoryGroupResolution) (out sso.DirectoryApplyResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = sso.DirectoryApplyResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.pool == nil || ctx == nil {
		return out, sso.ErrInvalidInput
	}
	if s.retainedGroupReplay {
		if err := validateRetainedGroupReplayBatch(batch); err != nil {
			return out, err
		}
	}
	if _, err := identity.ParseCommandID(string(generation)); err != nil {
		return out, sso.ErrInvalidInput
	}
	if batch.TenantID != s.scope.TenantID || batch.OrganizationID != s.scope.OrganizationID || batch.ConnectionID != s.scope.ConnectionID {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.scope.MaximumDuration)
	defer cancel()
	executor := &nativeDirectoryEdgeExecutor{service: s, generation: generation, resolved: resolved}
	reconciler, err := scimorganization.NewDirectoryReconciler(s.config.Mapping, executor)
	if err != nil {
		return out, sso.ErrInvalidInput
	}
	result, err := reconciler.ApplyDirectoryDelta(ctx, batch)
	if err != nil {
		if len(result.ChildOutcomes) != 0 && result.Checkpoint == ([32]byte{}) {
			if !executor.child.mayDisclose() {
				return out, sso.ErrForbidden
			}
			if executor.stoppedPrefix {
				stopErr := executor.child.settleStopped(ctx)
				if !executor.child.mayDisclose() {
					return out, sso.ErrForbidden
				}
				if stopErr != nil {
					return result, stopErr
				}
			}
			return result, err
		}
		return out, err
	}
	if executor.child == nil {
		return out, sso.ErrUnavailable
	}
	if err := executor.child.settle(ctx, result); err != nil {
		return out, err
	}
	// A known committed child must not be disclosed on a connection that
	// outlived the original observation while settling its cursor.
	if !executor.child.mayDisclose() {
		return out, sso.ErrForbidden
	}
	return result, nil
}

func (p *directorySyncChild) mayDisclose() bool {
	if p == nil {
		return false
	}
	_, err := p.admission.source.Bindings()
	return err == nil && p.service.scope.Clock.Now().Before(p.admission.validUntil)
}

// Only the configured native executor can enlist the original Work and load
// its authoritative result. The mapper retains no journal or cursor access.
type nativeDirectoryEdgeExecutor struct {
	service       *DirectoryGroupSyncService
	generation    identity.CommandID
	resolved      *directoryGroupResolution
	child         *directorySyncChild
	stoppedPrefix bool
}

func (e *nativeDirectoryEdgeExecutor) ExecuteMappedDirectoryMemberships(ctx context.Context, mapped scimorganization.DirectoryMembershipBatch) ([]sso.Completion, error) {
	if len(mapped.Memberships) == 0 || len(mapped.Memberships) != len(mapped.Source.Deltas) {
		return nil, sso.ErrInvalidInput
	}
	batch, err := e.service.prepareBatch(ctx, e.generation, mapped.Source, e.resolved, false, nil)
	if err != nil {
		return nil, err
	}
	e.child = batch
	receipts, stopped, err := executeDirectoryChildSequence(batch, len(mapped.Memberships), func(i int) (sso.Completion, bool, error) {
		child, err := batch.prepareChild(mapped.Memberships[i])
		if err != nil {
			return sso.Completion{}, false, err
		}
		receipt, absent, err := child.executeOriginal(ctx)
		if err == nil && len(mapped.Memberships) == 1 {
			batch.recoveredGroupReceipt = child.recoveredGroupReceipt
		}
		return receipt, absent, err
	})
	e.stoppedPrefix = stopped
	return receipts, err
}

// The admitted profile supplies each original child; absence, terminality,
// cancellation and prefix disclosure have the same rules for all batches.
func executeDirectoryChildSequence(batch *directorySyncChild, size int, run func(int) (sso.Completion, bool, error)) ([]sso.Completion, bool, error) {
	stopped := batch.generation.State == DirectorySyncCanceling || batch.generation.State == DirectorySyncCanceled
	stoppedAtPredecessor := batch.generation.State == DirectorySyncCanceled && batch.generation.Checkpoint == batch.batch.PredecessorCheckpoint
	var unstartedSuffix bool
	var lastCommitted int
	receipts := make([]sso.Completion, 0, size)
	for i := range size {
		receipt, absent, err := run(i)
		if absent && stopped {
			unstartedSuffix = true
			continue
		}
		if absent {
			return receipts, false, sso.ErrForbidden
		}
		if receipt.Feature != nil && receipt.Validate() == nil && !unstartedSuffix {
			receipts = append(receipts, receipt)
			if receipt.Outcome == identity.CommitOutcomeCommitted {
				lastCommitted = len(receipts)
			}
		}
		if err != nil {
			if stoppedAtPredecessor && lastCommitted != 0 {
				return receipts[:lastCommitted], false, sso.ErrDirectoryReconciliation
			}
			return receipts, false, err
		}
		if unstartedSuffix {
			// A completed tail after a genuinely unstarted child is not an
			// ordered prefix. Do not close the generation on that evidence.
			return receipts, false, sso.ErrDirectoryReconciliation
		}
	}
	if stoppedAtPredecessor {
		// A stale worker may get an abort receipt after cancellation closed.
		// It cannot extend the applied prefix or turn it into settlement.
		if lastCommitted == 0 || lastCommitted == size {
			return nil, false, sso.ErrDirectoryReconciliation
		}
		return receipts[:lastCommitted], false, sso.ErrDirectoryReconciliation
	}
	if batch.generation.State == DirectorySyncCanceling && unstartedSuffix && lastCommitted != 0 {
		return receipts[:lastCommitted], true, sso.ErrDirectoryReconciliation
	}
	if len(receipts) != size {
		return receipts, false, sso.ErrDirectoryReconciliation
	}
	return receipts, false, nil
}

type directoryEdgeAdmission struct {
	source     scimpostgres.DirectorySourceObservation
	bindings   scimpostgres.DirectorySourceBindings
	scope      authoritypg.AuthorityScope
	epoch      uint64
	validUntil time.Time
}

type directoryGroupResolution struct {
	stored    storedDirectoryGeneration
	admission directoryEdgeAdmission
}

func (s *DirectoryGroupSyncService) resolveBatch(ctx context.Context, id identity.CommandID, batch sso.DirectoryDeltaBatch) (directoryGroupResolution, error) {
	admitted, err := s.observe(ctx, id, batch)
	if err != nil {
		return directoryGroupResolution{}, err
	}
	stored, err := readDirectoryGeneration(ctx, s.pool, id, s.scope.TenantID, string(s.scope.OrganizationID), s.scope.ConnectionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return directoryGroupResolution{}, sso.ErrForbidden
	}
	if err != nil {
		return directoryGroupResolution{}, providerError(ctx, err)
	}
	return directoryGroupResolution{stored: stored, admission: admitted}, nil
}

func (s *DirectoryGroupSyncService) prepareBatch(ctx context.Context, id identity.CommandID, batch sso.DirectoryDeltaBatch, resolved *directoryGroupResolution, singleReceipt bool, role *scimorganization.DirectoryRoleIntent) (*directorySyncChild, error) {
	var bind func([32]byte) [32]byte
	if role != nil {
		bind = func(commitment [32]byte) [32]byte { return directoryRoleCommitment(commitment, *role) }
	}
	return s.prepareProfileBatch(ctx, id, batch, resolved, singleReceipt, bind)
}

func (s *DirectoryGroupSyncService) prepareProfileBatch(ctx context.Context, id identity.CommandID, batch sso.DirectoryDeltaBatch, resolved *directoryGroupResolution, singleReceipt bool, bind func([32]byte) [32]byte) (*directorySyncChild, error) {
	if resolved == nil {
		current, err := s.resolveBatch(ctx, id, batch)
		if err != nil {
			return nil, err
		}
		resolved = &current
	}
	current := resolved.stored.current
	if current.Mode != DirectorySyncApply || current.Provider != batch.ProviderID || current.Number != batch.Generation ||
		current.MappingVersion != batch.MappingVersion {
		return nil, sso.ErrForbidden
	}
	switch current.State {
	case DirectorySyncRunning, DirectorySyncReconciling, DirectorySyncCanceling:
	case DirectorySyncCanceled:
		// Group batches may recover a stopped prefix; a single receipt may recover
		// only a committed successor. Neither can start another child.
		if singleReceipt && current.Checkpoint == batch.PredecessorCheckpoint || !singleReceipt && len(batch.Deltas) < 2 {
			return nil, sso.ErrForbidden
		}
	default:
		return nil, sso.ErrForbidden
	}
	commitment, err := batch.Commitment()
	if err != nil {
		return nil, err
	}
	if bind != nil {
		commitment = bind(commitment)
	}
	child := &directorySyncChild{service: s, generation: current, batch: batch, commitment: commitment, admission: resolved.admission}
	if current.State == DirectorySyncReconciling || current.State == DirectorySyncCanceling {
		var pending bool
		err := s.pool.Raw().QueryRow(ctx, directoryPendingGroupBatchSQL, child.generationArgs()...).Scan(&pending)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !pending {
			return nil, sso.ErrForbidden
		}
		if err != nil {
			return nil, providerError(ctx, err)
		}
	}
	return child, nil
}

func (p *directorySyncChild) prepareChild(m scimorganization.DirectoryMembershipIntent) (*directorySyncChild, error) {
	batch := p.batch
	grantScope := organizationpg.DirectoryTeamGrantScope{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: organization.ID(batch.ProviderID),
		ConnectionID: organization.ID(batch.ConnectionID), GroupID: organization.ID(m.GroupID), TeamID: m.TeamID, UserID: m.UserID,
	}
	recordID, err := grantScope.RecordID()
	if err != nil {
		return nil, sso.ErrForbidden
	}
	child := *p
	child.edge = scimpostgres.DirectoryGroupEdge{GroupID: m.GroupID, UserID: m.MemberID, Present: m.Action == sso.DirectoryMembershipAdd}
	child.teamScope = grantScope
	child.binding = p.childBinding(m.CommandID, m.UserID, sso.DirectoryTeamMembershipOperation(), recordID)
	return &child, nil
}

func (p *directorySyncChild) observeTeamGrant(ctx context.Context, scope organizationpg.DirectoryTeamGrantScope, active bool) (organizationpg.DirectoryTeamGrantUpdate, error) {
	target, err := p.organizations().ObserveDirectoryTeamMembership(ctx, scope)
	if err != nil {
		return organizationpg.DirectoryTeamGrantUpdate{}, err
	}
	return p.prepareDirectoryTeamGrant(organizationpg.DirectoryTeamGrantInput{
		Scope: scope, ActorID: p.admission.bindings.ActorID, User: identity.User{ID: scope.UserID, TenantID: scope.TenantID, Status: identity.StatusActive, Version: target.UserVersion},
		OrganizationVersion: target.OrganizationVersion, CredentialVersion: target.CredentialVersion, MemberVersion: target.MemberVersion,
		MemberAuthorizationVersion: target.MemberAuthorizationVersion, TeamVersion: target.TeamVersion, ExpectedVersion: target.Version, Active: active,
	})
}

func (p *directorySyncChild) childBinding(command identity.CommandID, user identity.UserID, op identity.FeatureOperation, record string) identity.CommandBinding {
	correlation := sha256.Sum256(append(append([]byte("sso/postgres/directory-child/v1\x00"), p.generation.ID...), p.commitment[:]...))
	return identity.CommandBinding{
		CommandID: command, TenantID: p.batch.TenantID, UserID: user, ActorKind: authorization.SubjectServiceAccount, ActorID: p.admission.bindings.ActorID,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.service.scope.PolicyID, PolicyVersion: p.service.scope.PolicyVersion,
		CorrelationID: hex.EncodeToString(correlation[:]), RecordID: record,
	}
}

func (s *DirectoryGroupSyncService) observe(ctx context.Context, id identity.CommandID, batch sso.DirectoryDeltaBatch) (directoryEdgeAdmission, error) {
	source, err := s.config.Source.ObserveDirectorySource(ctx, scim.Scope{
		TenantID: batch.TenantID, OrganizationID: batch.OrganizationID, ProviderID: string(batch.ProviderID), ConnectionID: batch.ConnectionID,
	})
	if err != nil {
		return directoryEdgeAdmission{}, providerError(ctx, err)
	}
	return s.authorizeBatchAgainstSource(ctx, id, batch, source)
}

// authorizeBatchAgainstSource does not observe or renew SCIM authority. The
// native observation may be fresh for an ordinary request or recovered from
// the selected page's sealed custody; both require the same SSO batch policy.
func (s *DirectoryGroupSyncService) authorizeBatchAgainstSource(ctx context.Context, id identity.CommandID,
	batch sso.DirectoryDeltaBatch, source scimpostgres.DirectorySourceObservation) (directoryEdgeAdmission, error) {
	bindings, err := source.Bindings()
	if err != nil {
		return directoryEdgeAdmission{}, providerError(ctx, err)
	}
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(batch.TenantID),
		PolicyNamespace: s.config.AuthorityNamespace, SubjectID: authorization.SubjectID(bindings.ActorID)}
	epoch, err := s.authority.Get(ctx, scope)
	if err != nil || epoch.Version == 0 {
		return directoryEdgeAdmission{}, sso.ErrForbidden
	}
	now := s.scope.Clock.Now().UTC()
	decision := s.applyDecision(now, id, batch, bindings.ActorID)
	evidence, err := s.config.ApplyAuthorization.ObserveDirectoryGroupAuthorization(ctx, decision.Clone(), epoch.Version)
	if err != nil {
		return directoryEdgeAdmission{}, providerError(ctx, err)
	}
	expiry := bindings.ValidUntil
	if evidence.ValidUntil.Before(expiry) {
		expiry = evidence.ValidUntil
	}
	if !reflect.DeepEqual(evidence.Context, decision) || evidence.Decision.Outcome != authorization.Allow ||
		evidence.Decision.Revision != decision.PolicyRevision || evidence.ActorAuthorizationVersion != epoch.Version ||
		!s.scope.Clock.Now().Before(expiry) {
		return directoryEdgeAdmission{}, sso.ErrForbidden
	}
	return directoryEdgeAdmission{source: source, bindings: bindings, scope: scope, epoch: epoch.Version, validUntil: expiry}, nil
}

func (s *DirectoryGroupSyncService) applyDecision(now time.Time, id identity.CommandID, b sso.DirectoryDeltaBatch, actor identity.ActorID) authorization.DecisionContext {
	action := s.applyAction
	if action == "" {
		action = directoryApplyAction
	}
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.scope.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(actor)},
		Action: action, Resource: authorization.Resource{Type: "sso.directory-generation", ID: authorization.ResourceID(id), Attributes: authorization.Attributes{
			"sso.organization": authorization.StringValue(string(b.OrganizationID)), "sso.provider": authorization.StringValue(string(b.ProviderID)),
			"sso.connection": authorization.StringValue(b.ConnectionID), "sso.mapping-version": authorization.StringValue(strconv.FormatUint(b.MappingVersion, 10)),
		}}, Environment: authorization.Environment{Time: now},
	}}
}
