package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const directorySourcePassAdvanceEvent = "directory_sync.source_pass_advanced.v1"

// Only the selected-page owner constructs this after canonical mapping covers
// every eligible effect. It is not inferred from page exhaustion or empty page
// flags. The participant matches that selection to the exact original custody
// and generation; zero, foreign and substituted selections deny.
type directorySourcePassNoEffects struct {
	key    directorySourcePassGeneration
	before [32]byte
	next   [32]byte
	source [32]byte
}

type directorySourcePassAdvancePhase struct {
	service   *DirectoryGroupSyncService
	key       directorySourcePassGeneration
	before    directorySourcePassFrontier
	next      directorySourcePassFrontier
	custody   scimpostgres.DirectorySourcePassAdvanceCustody
	fields    []identity.FeatureField
	noEffects *directorySourcePassNoEffects
	effects   *directorySourcePassAdvanceEffects
	admission directoryEdgeAdmission
	binding   identity.CommandBinding
	command   identity.Command
	ordinal   uint8
	// Nonzero only when recovering an already authorized original request.
	recoveryExpectedVersion uint64
}

func directorySourcePassAdvanceFrontierCommitment(f directorySourcePassFrontier) [32]byte {
	framed := []byte("sso/directory-source-pass-frontier/v1\x00")
	framed = binary.BigEndian.AppendUint64(framed, f.connectionVersion)
	framed = binary.BigEndian.AppendUint64(framed, f.epoch)
	for _, value := range [][]byte{[]byte(f.validUntil.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")), []byte(f.phase), f.cursor, f.terminal} {
		framed = binary.BigEndian.AppendUint64(framed, uint64(len(value)))
		framed = append(framed, value...)
	}
	defer clear(framed)
	return sha256.Sum256(framed)
}

func directorySourcePassAdvanceSourceCommitment(fields []identity.FeatureField) ([32]byte, error) {
	if len(fields) != 2 || fields[0].Name != "scim.directory-source" || fields[1].Name != "scim.directory-source-pass-epoch" {
		return [32]byte{}, identity.ForbiddenError{}
	}
	framed := []byte("sso/directory-source-pass-advance-source/v1\x00")
	defer func() { clear(framed) }()
	for _, field := range fields {
		if len(field.Value.Bytes) != sha256.Size ||
			!reflect.DeepEqual(field.Value, identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: field.Value.Bytes}) {
			return [32]byte{}, identity.ForbiddenError{}
		}
		framed = binary.BigEndian.AppendUint64(framed, uint64(len(field.Value.Bytes)))
		framed = append(framed, field.Value.Bytes...)
	}
	return sha256.Sum256(framed), nil
}

func (*directorySourcePassAdvancePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSODirectorySyncSourcePassAdvanceRegistration().Contributor
}

func (*directorySourcePassAdvancePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.SSODirectorySyncSourcePassAdvanceOperation()}
}

func (*directorySourcePassAdvancePhase) registration() kernel.FeatureRegistration {
	return kernel.SSODirectorySyncSourcePassAdvanceRegistration()
}

func (p *directorySourcePassAdvancePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: directorySourcePassAdvanceEvent,
		BeforeVersion: p.key.generation.Version, AfterVersion: p.key.generation.Version + 1}
}

func (p *directorySourcePassAdvancePhase) commandFields() ([]identity.FeatureField, error) {
	if p == nil || !p.validAdvance(time.Now().UTC()) {
		return nil, identity.ForbiddenError{}
	}
	source, err := directorySourcePassAdvanceSourceCommitment(p.fields)
	if err != nil {
		return nil, err
	}
	expectedEpoch, err := scimpostgres.DirectorySourcePassEpochField(scimpostgres.DirectorySourceEpoch{
		Scope: p.key.scope, ConnectionVersion: p.before.connectionVersion, Revision: p.before.epoch,
	})
	if err != nil || !reflect.DeepEqual(p.fields[1], expectedEpoch) {
		return nil, identity.ForbiddenError{}
	}
	before, next := directorySourcePassAdvanceFrontierCommitment(p.before), directorySourcePassAdvanceFrontierCommitment(p.next)
	if p.key.generation.Version == 0 || p.key.generation.Version == math.MaxUint64 {
		return nil, identity.ForbiddenError{}
	}
	var effectFields []identity.FeatureField
	if p.effects != nil {
		if p.noEffects != nil {
			return nil, identity.ForbiddenError{}
		}
		effectFields, err = p.effectfulCommandFields()
		if err != nil {
			return nil, err
		}
	} else if p.noEffects == nil || p.noEffects.key != p.key || p.noEffects.before != before || p.noEffects.next != next || p.noEffects.source != source {
		return nil, identity.ForbiddenError{}
	}
	fields := slices.Clone(p.fields)
	fields = append(fields,
		identity.FeatureField{Name: "sso.directory-advance-predecessor", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: before[:]}},
		identity.FeatureField{Name: "sso.directory-advance-successor", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: next[:]}},
		identity.FeatureField{Name: "sso.directory-advance-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.originalRequestVersion()}})
	fields = append(fields, effectFields...)
	slices.SortFunc(fields, func(a, b identity.FeatureField) int { return strings.Compare(a.Name, b.Name) })
	return fields, nil
}

func (p *directorySourcePassAdvancePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	fields, err := p.commandFields()
	spec, ok := c.Feature()
	if err != nil || !ok || c != p.command || spec.Binding != p.binding || spec.Operation != p.registration().Operation ||
		!reflect.DeepEqual(spec.Fields, fields) || !validDirectorySourcePassAdvanceRetainedBinding(p.binding, p.binding) ||
		p.binding.RecordID != string(p.key.generation.ID) || plan.Feature == nil || *plan.Feature != p.registration() ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || plan.SubjectType != "directory_sync_generation" ||
		plan.CommandCounters != nil || len(plan.Audits) != 1 {
		return identity.ForbiddenError{}
	}
	audit := plan.Audits[0]
	if audit.EventType != spec.Operation.OperationID || audit.SchemaVersion != 1 || !audit.Required || audit.RequiredRecordCount != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourcePassAdvancePhase) requireWorkScope(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p == nil || p.service == nil || p.service.config.Source == nil || c != p.command {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || registration != p.registration() || lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	fields, err := p.commandFields()
	if err != nil {
		return err
	}
	spec, ok := c.Feature()
	if !ok || spec.Binding != binding || spec.Operation != registration.Operation || !reflect.DeepEqual(spec.Fields, fields) {
		return identity.ForbiddenError{}
	}
	g, scope, s := p.key.generation, p.key.scope, p.service
	actor, err := s.config.Source.ConfiguredDirectorySourceActor(scope)
	commandID, commandErr := directorySourcePassAdvanceAttemptCommandID(scope, g.ID, p.originalRequestVersion(), p.ordinal)
	expectedState := DirectorySyncRunning
	if p.effects != nil {
		expectedState = DirectorySyncReconciling
	} else if p.ordinal != 0 {
		return identity.ForbiddenError{}
	}
	if err != nil || commandErr != nil || actor != binding.ActorID || binding.CommandID != commandID ||
		!validDirectorySourcePassAdvanceRetainedBinding(binding, binding) || binding.RecordID != string(g.ID) ||
		binding.TenantID != scope.TenantID || string(g.Provider) != scope.ProviderID || g.State != expectedState || g.Mode != DirectorySyncApply ||
		scope.TenantID != s.scope.TenantID || scope.OrganizationID != s.scope.OrganizationID || scope.ConnectionID != s.scope.ConnectionID ||
		binding.PolicyID != s.scope.PolicyID || binding.PolicyVersion != s.scope.PolicyVersion ||
		p.admission.scope.TenantID != authorization.TenantID(binding.TenantID) || p.admission.scope.PolicyNamespace != s.config.AuthorityNamespace ||
		p.admission.scope.SubjectID != authorization.SubjectID(actor) || p.admission.epoch == 0 ||
		g.AppliedCount > g.ReadCount || g.RejectedCount > g.ReadCount-g.AppliedCount {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourcePassAdvancePhase) requireCurrentAuthority(ctx context.Context, w kernel.Work) error {
	if err := authoritypg.RequireAuthority(ctx, w, p.admission.scope, p.admission.epoch, p.service.scope.MaximumDuration); err != nil {
		if errors.Is(err, authoritypg.ErrAuthorityDenied) {
			return identity.ForbiddenError{}
		}
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.admission.validUntil) || !p.validAdvance(now) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourcePassAdvancePhase) lockProvider(ctx context.Context, w kernel.Work) error {
	g, scope := p.key.generation, p.key.scope
	rows, err := w.Query(ctx, directoryStartLockProviderSQL, string(scope.TenantID), string(scope.OrganizationID), scope.ProviderID,
		strconv.FormatUint(g.ProviderVersion, 10), strconv.FormatUint(g.MappingVersion, 10))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var provider string
	if err := rows.Scan(&provider); err != nil {
		return err
	}
	if rows.Next() || provider != scope.ProviderID {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

// This exact generation selector remains bounded by the generation_id unique
// index. Both states require no pending batch and preserve checkpoint/counters.
const directorySourcePassAdvanceCountersSQL = `SELECT true FROM sso_providers.directory_sync_generations
 WHERE ` + directorySourcePassKeySQL + ` AND read_count=$11::numeric AND applied_count=$12::numeric AND rejected_count=$13::numeric FOR UPDATE`

func (p *directorySourcePassAdvancePhase) requireProjection(ctx context.Context, w kernel.Work, successor bool) error {
	key, want := p.key, p.before
	if successor {
		key.generation.Version++
		want = p.next
	}
	g := key.generation
	args := append(key.arguments(), strconv.FormatUint(g.ReadCount, 10), strconv.FormatUint(g.AppliedCount, 10), strconv.FormatUint(g.RejectedCount, 10))
	rows, err := w.Query(ctx, directorySourcePassAdvanceCountersSQL, args...)
	if err != nil {
		return err
	}
	if !rows.Next() {
		err := rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		return identity.ConflictError{}
	}
	var exact bool
	err = rows.Scan(&exact)
	duplicate := rows.Next()
	rowsErr := rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if rowsErr != nil {
		return rowsErr
	}
	if duplicate || !exact {
		return identity.UnavailableError{}
	}
	stored, err := readDirectorySourcePassFrontier(ctx, w, key)
	if err != nil {
		return err
	}
	if stored == nil || directorySourcePassAdvanceFrontierCommitment(*stored) != directorySourcePassAdvanceFrontierCommitment(want) {
		return identity.ConflictError{}
	}
	return nil
}

func (p *directorySourcePassAdvancePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.requireWorkScope(ctx, w, c); err != nil {
		return zero, err
	}
	if err := p.service.config.Source.RequireDirectorySourcePassAdvanceCustody(ctx, w, p, c, p.custody); err != nil {
		return zero, err
	}
	if err := p.requireCurrentAuthority(ctx, w); err != nil {
		return zero, err
	}
	if err := p.lockProvider(ctx, w); err != nil {
		return zero, err
	}
	if p.effects != nil {
		if _, err := settleDirectorySourcePassAdvanceEffects(ctx, w, p, c, p.effects.original, p.effects.result); err != nil {
			return zero, err
		}
	} else {
		if err := p.requireProjection(ctx, w, false); err != nil {
			return zero, err
		}
		if err := advanceDirectorySourcePassFrontier(ctx, w, p.key, &p.before, p.next); err != nil {
			return zero, err
		}
	}
	lifecycle := p.lifecycle()
	return identity.FeatureReceipt{Operation: p.registration().Operation, BeforeVersion: lifecycle.BeforeVersion, AfterVersion: lifecycle.AfterVersion}, nil
}

func (p *directorySourcePassAdvancePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.requireWorkScope(ctx, w, c); err != nil {
		return err
	}
	if err := p.service.config.Source.RequireDirectorySourcePassAdvanceCustodyAtCommit(ctx, w, p, c, p.custody); err != nil {
		return err
	}
	if err := p.requireCurrentAuthority(ctx, w); err != nil {
		return err
	}
	if err := p.lockProvider(ctx, w); err != nil {
		return err
	}
	if p.effects != nil {
		return requireDirectorySourcePassAdvanceEffectsSuccessor(ctx, w, p, c, p.effects.original, p.effects.result)
	}
	return p.requireProjection(ctx, w, true)
}

func (p *directorySourcePassAdvancePhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || registration != p.registration() || !validDirectorySourcePassAdvanceRetainedBinding(binding, binding) ||
		lifecycle.EventType != directorySourcePassAdvanceEvent || lifecycle.BeforeVersion == 0 || lifecycle.BeforeVersion == math.MaxUint64 ||
		lifecycle.AfterVersion != lifecycle.BeforeVersion+1 || p.service == nil || p.service.config.Source == nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	scope, configured := p.key.scope, p.service.scope
	expected := p.recoveryExpectedVersion
	if expected == 0 {
		expected = p.key.generation.Version
	}
	before := lifecycle.BeforeVersion
	held := expected != 0 && expected == before-1
	if before != expected && !held || p.ordinal != 0 && !held {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	actor, actorErr := p.service.config.Source.ConfiguredDirectorySourceActor(scope)
	commandID, commandErr := directorySourcePassAdvanceAttemptCommandID(scope, identity.CommandID(binding.RecordID), expected, p.ordinal)
	if actorErr != nil || commandErr != nil || actor != binding.ActorID || binding.CommandID != commandID || binding.TenantID != scope.TenantID ||
		scope.TenantID != configured.TenantID || scope.OrganizationID != configured.OrganizationID || scope.ConnectionID != configured.ConnectionID {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This participant's frontier, audit and event share one atomic native Work.
	// Only the kernel's locked expired pending journal proves this noncommit;
	// current generation/custody freshness cannot establish historical outcome.
	return kernel.RecoveryNotCommitted, nil
}
