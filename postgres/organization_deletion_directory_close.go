package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// OrganizationDeletionDirectoryCloseAction is the action the host policy
// authorizes for the organization deletion service actor on one deleted
// organization's directory sync generation, as a resource of
// kernel.SSODirectorySyncGenerationResource.
const OrganizationDeletionDirectoryCloseAction = "identity.sso.directory-sync-generation-close.organization-deletion"

const organizationDeletionDirectoryCloseSubject = "directory_sync_generation"

// OrganizationDeletionDirectoryCloseConfig selects the organization deletion
// service actor, its policy, and the kernel coordinator its commands run on.
type OrganizationDeletionDirectoryCloseConfig struct {
	ActorID         identity.ActorID
	Authorization   authorization.Service
	Clock           clock.Clock
	MaximumDuration time.Duration
	PolicyID        string
	PolicyVersion   uint64
	Coordinator     kernel.CoordinatorConfig
}

func (OrganizationDeletionDirectoryCloseConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.OrganizationDeletionDirectoryCloseConfig(redacted)"))
}
func (OrganizationDeletionDirectoryCloseConfig) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.OrganizationDeletionDirectoryCloseConfig(redacted)")
}
func (OrganizationDeletionDirectoryCloseConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (OrganizationDeletionDirectoryCloseConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// OrganizationDeletionDirectoryClose closes a deleted organization's open
// directory sync generation as the organization deletion service actor:
// archive ended every SSO administrator's authority, so none can cancel it.
// Each call is one transition, one version: a running generation without a
// batch, and a canceling one, close as canceled; a reconciling one, or a
// running one holding a batch, goes to canceling first. A held batch is
// dropped, never applied: every directory child's commit fence locks the
// active organization row, which archive's update conflicts with, so no
// child of an archived organization can commit.
type OrganizationDeletionDirectoryClose struct {
	pool          *database.Pool
	config        OrganizationDeletionDirectoryCloseConfig
	directory     *kernel.Repository
	organizations *organizationpg.Repository
}

// Format redacts the borrowed owners.
func (*OrganizationDeletionDirectoryClose) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.OrganizationDeletionDirectoryClose(redacted)"))
}
func (*OrganizationDeletionDirectoryClose) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*OrganizationDeletionDirectoryClose) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewOrganizationDeletionDirectoryClose validates the configuration without
// I/O.
func NewOrganizationDeletionDirectoryClose(pool *database.Pool, c OrganizationDeletionDirectoryCloseConfig) (*OrganizationDeletionDirectoryClose, error) {
	if pool == nil || pool.Raw() == nil || !providerID(string(c.ActorID)) || c.MaximumDuration <= 0 || c.MaximumDuration > 5*time.Second ||
		!providerID(c.PolicyID) || c.PolicyVersion == 0 {
		return nil, sso.ErrInvalidInput
	}
	for _, owner := range []any{c.Clock, c.Authorization} {
		if owner == nil {
			return nil, sso.ErrInvalidInput
		}
		if v := reflect.ValueOf(owner); (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface || v.Kind() == reflect.Func) && v.IsNil() {
			return nil, sso.ErrInvalidInput
		}
	}
	coordinator := &c.Coordinator
	if coordinator.QueryPolicy == nil || coordinator.AdmissionPolicy == nil ||
		coordinator.QueryPolicy.PolicyVersion != c.PolicyVersion || coordinator.AdmissionPolicy.PolicyVersion != c.PolicyVersion {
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
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	organizations, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: c.MaximumDuration})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return &OrganizationDeletionDirectoryClose{pool: pool, config: c, directory: directory, organizations: organizations}, nil
}

// OrganizationDeletionDirectoryCloseRequest names one generation of the
// organization under the organization deletion's cascade and generation.
type OrganizationDeletionDirectoryCloseRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	CascadeID      organization.CascadeID
	Generation     uint64
	GenerationID   identity.CommandID
}

// OrganizationDeletionDirectoryCloseResult reports the generation's state and
// version after the call. Closed reports that it is no longer open.
type OrganizationDeletionDirectoryCloseResult struct {
	State   DirectorySyncState
	Version uint64
	Closed  bool
}

// organizationDeletionDirectoryCloseReadSQL reads the generation's scope and
// current state for the close.
const organizationDeletionDirectoryCloseReadSQL = `SELECT provider_id,connection_id,state,version::text,pending_batch IS NOT NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1 AND tenant_id=$2 AND organization_id=$3`

type organizationDeletionDirectoryGeneration struct {
	provider, connection string
	state                DirectorySyncState
	version              uint64
	batch                bool
}

func directorySyncStateOpen(state DirectorySyncState) bool {
	return state == DirectorySyncRunning || state == DirectorySyncReconciling || state == DirectorySyncCanceling
}

// Close runs one close transition of an open generation of the organization
// under deletion and reports its state afterwards; an already closed
// generation is reported without a command. Call it again while Closed is
// false: a close takes at most two transitions. An organization whose
// deletion is not pending, a generation of another organization, or an
// unauthorized actor is refused with sso.ErrForbidden before any command; a
// generation that changed concurrently is sso.ErrConflict, which a new call
// resolves by reading it again.
func (c *OrganizationDeletionDirectoryClose) Close(ctx context.Context, r OrganizationDeletionDirectoryCloseRequest) (out OrganizationDeletionDirectoryCloseResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = OrganizationDeletionDirectoryCloseResult{}, sso.ErrUnavailable
		}
	}()
	if c == nil || ctx == nil || !providerID(string(r.TenantID)) || !providerID(string(r.OrganizationID)) || r.Generation == 0 {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.GenerationID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	if _, err := organization.ParseCascadeID(string(r.CascadeID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.MaximumDuration)
	defer cancel()
	g, err := c.read(ctx, r)
	if err != nil {
		return out, err
	}
	query := organizationpg.DeletionPendingQuery{TenantID: r.TenantID, OrganizationID: r.OrganizationID, CascadeID: r.CascadeID, Generation: r.Generation}
	if _, err := c.organizations.ObserveDeletionPending(ctx, query); err != nil {
		return out, providerError(ctx, err)
	}
	caller, err := c.authorize(ctx, r, c.config.Clock.Now().UTC())
	if err != nil {
		return out, err
	}
	if !directorySyncStateOpen(g.state) {
		// Reported only under the pending deletion and current authority.
		return OrganizationDeletionDirectoryCloseResult{State: g.state, Version: g.version, Closed: true}, nil
	}
	for attempt := uint32(0); attempt < maximumOrganizationDeletionAttempts; attempt++ {
		phase, err := c.phase(r, query, g, attempt)
		if err != nil {
			return out, err
		}
		coordinator, registry, err := c.coordinator(phase)
		if err != nil {
			return out, providerError(ctx, err)
		}
		recovery := providerRecovery(phase.binding)
		observed, err := coordinator.ObserveCommandAdmission(ctx, recovery, caller)
		// A refused attempt's record comes back with its original refusal as
		// the error; it is this attempt's terminal outcome, not a refusal of
		// the observation.
		if err != nil && !(observed.Record.Binding.CommandID != "" && refusedAttempt(observed.Record.Outcome)) {
			return out, providerError(ctx, err)
		}
		if err == nil && observed.Validate() != nil {
			return out, sso.ErrUnavailable
		}
		if !observed.Absent {
			if observed.Record.Binding != phase.binding {
				return out, sso.ErrForbidden
			}
			if refusedAttempt(observed.Record.Outcome) {
				// A refused attempt keeps its outcome; the next runs anew.
				continue
			}
			receipt, err := coordinator.RecoverFeatureCommand(ctx, recovery, caller)
			return c.disclose(ctx, r, phase, receipt, err)
		}
		plan, err := phase.declare(registry, caller.Request.Environment.Time)
		if err != nil {
			return out, providerError(ctx, err)
		}
		receipt, owned, err := executeProviderFeatureCommand(ctx, coordinator, phase.binding, phase.command, plan)
		if !owned && receipt.Binding.CommandID != "" {
			return out, sso.ErrConflict
		}
		return c.disclose(ctx, r, phase, receipt, err)
	}
	return out, sso.ErrUnavailable
}

func (c *OrganizationDeletionDirectoryClose) read(ctx context.Context, r OrganizationDeletionDirectoryCloseRequest) (organizationDeletionDirectoryGeneration, error) {
	var g organizationDeletionDirectoryGeneration
	var state, version string
	err := c.pool.Raw().QueryRow(ctx, organizationDeletionDirectoryCloseReadSQL, string(r.GenerationID), string(r.TenantID), string(r.OrganizationID)).
		Scan(&g.provider, &g.connection, &state, &version, &g.batch)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, sso.ErrForbidden
	}
	if err != nil {
		return g, storeError(ctx, err)
	}
	if g.version, err = strconv.ParseUint(version, 10, 64); err != nil || g.version == 0 || g.version == ^uint64(0) {
		return g, sso.ErrUnavailable
	}
	g.state = DirectorySyncState(state)
	return g, nil
}

// authorize decides the service actor's close of the exact generation at
// at, returning the decision context the kernel's query policy checks.
func (c *OrganizationDeletionDirectoryClose) authorize(ctx context.Context, r OrganizationDeletionDirectoryCloseRequest, at time.Time) (authorization.DecisionContext, error) {
	decision := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.config.PolicyVersion), Request: authorization.Request{
		Tenant:  authorization.TenantID(r.TenantID),
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.config.ActorID)},
		Action:  OrganizationDeletionDirectoryCloseAction,
		Resource: authorization.Resource{Type: kernel.SSODirectorySyncGenerationResource, ID: authorization.ResourceID(r.GenerationID), Attributes: authorization.Attributes{
			"sso.organization":                 authorization.StringValue(string(r.OrganizationID)),
			"organization-deletion.cascade":    authorization.StringValue(string(r.CascadeID)),
			"organization-deletion.generation": authorization.StringValue(strconv.FormatUint(r.Generation, 10)),
		}},
		Environment: authorization.Environment{Time: at},
	}}
	got, err := c.config.Authorization.Decide(ctx, decision.Clone())
	if err != nil {
		if cause := ctx.Err(); cause != nil {
			return authorization.DecisionContext{}, cause
		}
		return authorization.DecisionContext{}, sso.ErrUnavailable
	}
	if got.Outcome != authorization.Allow || got.Revision != decision.PolicyRevision {
		return authorization.DecisionContext{}, sso.ErrForbidden
	}
	return decision, nil
}

func (c *OrganizationDeletionDirectoryClose) coordinator(phase kernel.Contributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{c.directory, audits, outbox, phase})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(c.pool, registry, c.config.Coordinator)
	return coordinator, registry, err
}

// organizationDeletionDirectoryCloseTarget is the one transition the close
// takes from state: open with a batch, or reconciling, first to canceling.
func organizationDeletionDirectoryCloseTarget(g organizationDeletionDirectoryGeneration) DirectorySyncState {
	if g.state == DirectorySyncCanceling || g.state == DirectorySyncRunning && !g.batch {
		return DirectorySyncCanceled
	}
	return DirectorySyncCanceling
}

func (c *OrganizationDeletionDirectoryClose) phase(r OrganizationDeletionDirectoryCloseRequest, query organizationpg.DeletionPendingQuery,
	g organizationDeletionDirectoryGeneration, attempt uint32,
) (*organizationDeletionDirectoryClosePhase, error) {
	target := organizationDeletionDirectoryCloseTarget(g)
	digest := sha256.Sum256([]byte("sso/organization-deletion-directory-close/v1\x00" + string(r.TenantID) + "\x00" + string(r.OrganizationID) + "\x00" +
		string(r.CascadeID) + "\x00" + strconv.FormatUint(r.Generation, 10) + "\x00" + string(r.GenerationID) + "\x00" + strconv.FormatUint(g.version, 10) +
		"\x00" + strconv.FormatUint(uint64(attempt), 10)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	op := identity.SSODirectoryGenerationCloseOrganizationDeletionOperation()
	p := &organizationDeletionDirectoryClosePhase{owner: c, query: query, generation: g, target: target, binding: identity.CommandBinding{
		CommandID: id, TenantID: r.TenantID, ActorID: c.config.ActorID, ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(r.GenerationID),
		CorrelationID: string(r.CascadeID), PolicyID: c.config.PolicyID, PolicyVersion: c.config.PolicyVersion,
	}}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: []identity.FeatureField{
		text("organization-deletion.cascade", string(r.CascadeID)),
		text("organization-deletion.generation", strconv.FormatUint(r.Generation, 10)),
		text("directory-sync.organization", string(r.OrganizationID)),
		text("directory-sync.provider", g.provider), text("directory-sync.connection", g.connection),
		text("directory-sync.prior-state", string(g.state)), text("directory-sync.target-state", string(target)),
	}})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return p, nil
}

func (c *OrganizationDeletionDirectoryClose) disclose(ctx context.Context, r OrganizationDeletionDirectoryCloseRequest, p *organizationDeletionDirectoryClosePhase,
	receipt identity.CommandResult, failure error,
) (OrganizationDeletionDirectoryCloseResult, error) {
	var zero OrganizationDeletionDirectoryCloseResult
	if failure != nil {
		return zero, providerError(ctx, failure)
	}
	if receipt.Binding != p.binding || receipt.Validate() != nil || receipt.Feature == nil || *receipt.Feature != p.receipt() {
		return zero, sso.ErrForbidden
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	g, err := c.read(ctx, r)
	if err != nil {
		return zero, err
	}
	if _, err := c.authorize(ctx, r, c.config.Clock.Now().UTC()); err != nil {
		return zero, err
	}
	return OrganizationDeletionDirectoryCloseResult{State: g.state, Version: g.version, Closed: !directorySyncStateOpen(g.state)}, nil
}

type organizationDeletionDirectoryClosePhase struct {
	owner      *OrganizationDeletionDirectoryClose
	query      organizationpg.DeletionPendingQuery
	generation organizationDeletionDirectoryGeneration
	target     DirectorySyncState
	binding    identity.CommandBinding
	command    identity.Command
}

var _ kernel.FeatureCommitContributor = (*organizationDeletionDirectoryClosePhase)(nil)

func (*organizationDeletionDirectoryClosePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSODirectoryGenerationCloseOrganizationDeletionRegistration().Contributor
}

func (*organizationDeletionDirectoryClosePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSODirectoryGenerationCloseOrganizationDeletionRegistration().Operation}
}

func (p *organizationDeletionDirectoryClosePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.directory_sync.generation_closed.v1", BeforeVersion: p.generation.version, AfterVersion: p.generation.version + 1}
}

func (p *organizationDeletionDirectoryClosePhase) receipt() identity.FeatureReceipt {
	return identity.FeatureReceipt{Operation: identity.SSODirectoryGenerationCloseOrganizationDeletionOperation(),
		BeforeVersion: p.generation.version, AfterVersion: p.generation.version + 1}
}

func (p *organizationDeletionDirectoryClosePhase) declare(registry *kernel.ContributorRegistry, at time.Time) (kernel.CommandPlan, error) {
	b, feature, lifecycle := p.binding, kernel.SSODirectoryGenerationCloseOrganizationDeletionRegistration(), p.lifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: at, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: organizationDeletionDirectoryCloseSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": organizationDeletionDirectoryCloseSubject, "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(lifecycle.AfterVersion, 10),
			"retention.class": "protected", "directory_sync.prior_state": string(p.generation.state), "directory_sync.state": string(p.target),
			"directory_sync.batch_dropped":       strconv.FormatBool(p.generation.batch && p.target == DirectorySyncCanceled),
			"organization_deletion.organization": string(p.query.OrganizationID),
			"organization_deletion.cascade":      string(p.query.CascadeID),
			"organization_deletion.generation":   strconv.FormatUint(p.query.Generation, 10)}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, feature.Operation, organizationDeletionDirectoryCloseSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &feature, SubjectType: organizationDeletionDirectoryCloseSubject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *organizationDeletionDirectoryClosePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != kernel.SSODirectoryGenerationCloseOrganizationDeletionRegistration() ||
		plan.SubjectType != organizationDeletionDirectoryCloseSubject || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != p.binding.OperationID || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

const organizationDeletionDirectoryProviderLockSQL = `SELECT true FROM sso_providers.providers
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 FOR NO KEY UPDATE`

// organizationDeletionDirectoryCloseSQL takes the generation from its exact
// prior state and version to the target, one version on. Canceled drops any
// batch together with the custody that installed migrations attach to it:
// the original page and the selected source pass page, which their guards
// require to clear in the same update.
func organizationDeletionDirectoryCloseSQL(original, page bool) string {
	set := `state=$6,version=version+1,pending_batch=CASE WHEN $6='canceled' THEN NULL ELSE pending_batch END`
	if original {
		set += `,pending_original=CASE WHEN $6='canceled' THEN NULL ELSE pending_original END`
	}
	if page {
		set += `,source_pass_pending_page=CASE WHEN $6='canceled' THEN NULL ELSE source_pass_pending_page END`
	}
	return `UPDATE sso_providers.directory_sync_generations SET ` + set + `
 WHERE generation_id=$1 AND tenant_id=$2 AND organization_id=$3 AND state=$4 AND version=$5::numeric AND version<18446744073709551615`
}

// organizationDeletionDirectoryColumnsSQL reports which optional custody
// columns are installed.
const organizationDeletionDirectoryColumnsSQL = `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('sso_providers.directory_sync_generations') AND attname='pending_original' AND attnum>0 AND NOT attisdropped),
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('sso_providers.directory_sync_generations') AND attname='source_pass_pending_page' AND attnum>0 AND NOT attisdropped)`

// fence holds the generation's provider, if any, then the organization
// owner's pending deletion last, so no organization lock is held while a
// provider lock is taken.
func (p *organizationDeletionDirectoryClosePhase) fence(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.SSODirectoryGenerationCloseOrganizationDeletionRegistration() || lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if _, err := p.owner.authorize(ctx, OrganizationDeletionDirectoryCloseRequest{TenantID: p.query.TenantID, OrganizationID: p.query.OrganizationID,
		CascadeID: p.query.CascadeID, Generation: p.query.Generation, GenerationID: identity.CommandID(p.binding.RecordID)}, now.UTC()); err != nil {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, organizationDeletionDirectoryProviderLockSQL, string(p.query.TenantID), string(p.query.OrganizationID), p.generation.provider)
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if _, err := p.owner.organizations.RequireDeletionPending(ctx, w, p, p.query); err != nil {
		if errors.Is(err, organization.ErrForbidden) {
			return identity.ForbiddenError{}
		}
		return identity.UnavailableError{}
	}
	return nil
}

func (p *organizationDeletionDirectoryClosePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.fence(ctx, w, command); err != nil {
		return zero, err
	}
	rows, err := w.Query(ctx, organizationDeletionDirectoryColumnsSQL)
	if err != nil {
		return zero, err
	}
	var original, page bool
	ok := rows.Next() && rows.Scan(&original, &page) == nil
	rows.Close()
	if !ok || rows.Err() != nil {
		return zero, identity.UnavailableError{}
	}
	update := organizationDeletionDirectoryCloseSQL(original, page)
	count, err := w.Exec(ctx, update, p.binding.RecordID, string(p.query.TenantID), string(p.query.OrganizationID),
		string(p.generation.state), strconv.FormatUint(p.generation.version, 10), string(p.target))
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return p.receipt(), nil
}

const organizationDeletionDirectoryCloseCheckSQL = `SELECT state,version::text FROM sso_providers.directory_sync_generations
 WHERE generation_id=$1 AND tenant_id=$2 AND organization_id=$3`

func (p *organizationDeletionDirectoryClosePhase) committed(ctx context.Context, query func(context.Context, string, ...any) (*kernel.WorkRows, error)) (bool, error) {
	rows, err := query(ctx, organizationDeletionDirectoryCloseCheckSQL, p.binding.RecordID, string(p.query.TenantID), string(p.query.OrganizationID))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var state, version string
	if !rows.Next() {
		return false, rows.Err()
	}
	if err := rows.Scan(&state, &version); err != nil {
		return false, err
	}
	return DirectorySyncState(state) == p.target && version == strconv.FormatUint(p.generation.version+1, 10), rows.Err()
}

func (p *organizationDeletionDirectoryClosePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.fence(ctx, w, command); err != nil {
		return err
	}
	done, err := p.committed(ctx, w.Query)
	if err != nil || !done {
		return identity.UnavailableError{}
	}
	return nil
}

// RecoverParticipant runs only for a pending journal. The close's effects
// commit in the same transaction as its receipt, so a pending journal means
// this attempt did not commit; the current generation may have changed
// under another command.
func (p *organizationDeletionDirectoryClosePhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.SSODirectoryGenerationCloseOrganizationDeletionRegistration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return kernel.RecoveryNotCommitted, nil
}
