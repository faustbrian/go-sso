package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// ssoOrganizationDeletionRevokeOperation is the system action that revokes a
// deleted organization's remote grant. Its service actor may run it only for
// a grant of an organization whose deletion is admitted.
const ssoOrganizationDeletionRevokeOperation = "identity.sso.organization-deletion.revoke-grant"

const ssoOrganizationDeletionRevocationSubject = "provider_grant"

// SSOOrganizationDeletionRevocationConfig selects the service actor the host
// policy authorizes for ssoOrganizationDeletionRevokeOperation, and the
// providers opted into revocation with their trusted endpoints. It must list
// the same providers as SSOOrganizationDeletionConfig.RevocableProviders.
type SSOOrganizationDeletionRevocationConfig struct {
	ActorID   identity.ActorID
	Endpoints []ProviderGrantRevocationEndpoint
}

// SSOOrganizationDeletionRevocation revokes, as the system, the remote grant
// of each token set an organization deletion keeps for revocation. Each grant
// gets exactly one attempt: the grant fence allows one send, so a replay
// returns the committed attempt's receipt and never sends again. It never
// erases; the organization deletion consumer removes what remains.
type SSOOrganizationDeletionRevocation struct {
	login     *ProviderOAuth2LoginCompletionService
	actor     identity.ActorID
	endpoints map[providerLoginProfileKey]string
	outcomes  providerLoginPayloadConfig
	// send is nil in production, where the provider's Revoke sends; an
	// internal test replaces it on its own instance.
	send providerGrantRevokeSend
}

// Format redacts the borrowed owners.
func (*SSOOrganizationDeletionRevocation) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.SSOOrganizationDeletionRevocation(redacted)"))
}
func (*SSOOrganizationDeletionRevocation) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOOrganizationDeletionRevocation) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// NewSSOOrganizationDeletionRevocation validates the configuration without
// I/O. Every endpoint must name an installed OAuth2 login profile.
func NewSSOOrganizationDeletionRevocation(login *ProviderOAuth2LoginCompletionService, cfg SSOOrganizationDeletionRevocationConfig) (*SSOOrganizationDeletionRevocation, error) {
	if login == nil || login.start == nil || !providerID(string(cfg.ActorID)) || len(cfg.Endpoints) == 0 || len(cfg.Endpoints) > 128 {
		return nil, sso.ErrInvalidInput
	}
	start := login.start
	endpoints := make(map[providerLoginProfileKey]string, len(cfg.Endpoints))
	for _, endpoint := range cfg.Endpoints {
		key := providerLoginProfileKey{endpoint.OrganizationID, endpoint.ProviderID}
		if _, ok := login.profiles[key]; !ok || endpoints[key] != "" || endpoint.URL == "" {
			return nil, sso.ErrInvalidInput
		}
		endpoints[key] = endpoint.URL
	}
	outcomes, err := localProviderGrantOutcomes(start.payload.StateKeys, start.payload.CurrentStateKey, "sso-organization-deletion-revoke-outcome-key-v1/")
	if err != nil {
		return nil, err
	}
	return &SSOOrganizationDeletionRevocation{login: login, actor: cfg.ActorID, endpoints: endpoints, outcomes: outcomes}, nil
}

// ssoOrganizationDeletionRevocableGrantsSQL lists the deletion's retained
// grants at providers opted into revocation that have no attempt yet.
var ssoOrganizationDeletionRevocableGrantsSQL = `SELECT v.callback_command_id FROM sso_providers.provider_login_token_sets v
 WHERE v.tenant_id=$1 AND v.organization_id=$2 AND v.token_ciphertext IS NOT NULL AND ` + ssoOrganizationDeletionKeptSQL("v", "$3") + `
 AND NOT EXISTS(SELECT 1 FROM sso_providers.provider_grant_revocation_receipts r
  WHERE r.tenant_id=v.tenant_id AND r.callback_command_id=decode(translate(v.callback_command_id,'-_','+/')||'==','base64')
  AND r.token_version=v.token_version)
 ORDER BY v.callback_command_id LIMIT 100`

// RevocableGrants lists up to 100 retained grants of the deletion that still
// need their revocation attempt.
func (s *SSOOrganizationDeletionRevocation) RevocableGrants(ctx context.Context, scope SSOOrganizationDeletionScope) ([]identity.CommandID, error) {
	if _, ok := ssoOrganizationDeletionSource(ctx, scope); s == nil || !ok {
		return nil, sso.ErrInvalidInput
	}
	providers := []string{}
	for key := range s.endpoints {
		if string(key.organization) == scope.OrganizationID {
			providers = append(providers, string(key.provider))
		}
	}
	rows, err := s.login.start.router.pool.Raw().Query(ctx, ssoOrganizationDeletionRevocableGrantsSQL, string(scope.TenantID), scope.OrganizationID, providers)
	if err != nil {
		return nil, storeError(ctx, err)
	}
	defer rows.Close()
	grants := []identity.CommandID{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, storeError(ctx, err)
		}
		grants = append(grants, identity.CommandID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, storeError(ctx, err)
	}
	return grants, nil
}

const ssoOrganizationDeletionGrantReadSQL = `SELECT organization_id,provider_id,start_command_id,callback_command_id,callback_generation::text,
 tenant_id::text,user_id::text,account_id::text,account_provider::text,issuer,subject,account_version::text,social_link_version::text,
 token_version::text,provider_version::text,credential_generation::text,mapping_version::text,requested_scopes,granted_scopes,
 scope_reported,received_at_seconds,received_at_nanoseconds,access_expires_at_seconds,access_expires_at_nanoseconds,token_ciphertext
FROM sso_providers.provider_login_token_sets
WHERE tenant_id=$1 AND callback_command_id=$2 AND organization_id=$3 AND origin_operation='identity.sso.oauth-callback'`

// RevokeGrant runs the one revocation attempt for a retained grant of the
// deleted organization and returns the provider outcome its receipt records.
// A grant outside an admitted deletion, or at a provider not opted into
// revocation, is refused with sso.ErrForbidden. An ambiguous local commit is
// identity.UnknownCommitError; calling again replays the same attempt.
func (s *SSOOrganizationDeletionRevocation) RevokeGrant(ctx context.Context, scope SSOOrganizationDeletionScope, callback identity.CommandID) (ProviderGrantRevocationOutcome, error) {
	outcome, err := s.revokeGrant(ctx, scope, callback)
	if err != nil {
		// Callers match only sso sentinels and identity.UnknownCommitError.
		// An unknown commit stays one even when the caller's deadline has
		// also passed, so the attempt remains replayable by its identity.
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) {
			return "", unknown
		}
		return "", providerError(ctx, err)
	}
	return outcome, nil
}

func (s *SSOOrganizationDeletionRevocation) revokeGrant(ctx context.Context, scope SSOOrganizationDeletionScope, callback identity.CommandID) (ProviderGrantRevocationOutcome, error) {
	cascade, ok := ssoOrganizationDeletionSource(ctx, scope)
	if s == nil || !ok {
		return "", sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(callback)); err != nil || scope.TenantID != s.login.start.config.TenantID {
		return "", sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.login.start.config.Coordinator.MaximumDuration)
	defer cancel()
	p, err := s.admit(ctx, scope, cascade, callback)
	if errors.Is(err, sso.ErrForbidden) || errors.As(err, new(identity.ForbiddenError)) {
		// Once settled, the grant is removed (acknowledged) or erased by the
		// deletion consumer (any other outcome); this deletion's own receipt
		// still answers a replay of its attempt.
		if outcome, ok, replayErr := s.replayRemoved(ctx, scope, callback); replayErr != nil || ok {
			return outcome, replayErr
		}
	}
	if err != nil {
		return "", err
	}
	coord, registry, err := p.coordinator()
	if err != nil {
		return "", err
	}
	record, err := p.queryCommand(ctx, coord)
	var hidden identity.ForbiddenError
	if err != nil && !errors.As(err, &hidden) {
		return "", err
	}
	if err != nil || record.Outcome != identity.CommitOutcomeCommitted {
		// A hidden or invalid (absent) record means no attempt exists yet; a
		// visible one that is neither committed nor in progress is not this
		// path's to decide.
		if err == nil && record.Outcome != identity.CommitOutcomeInProgress && record.Outcome != identity.CommitOutcomeInvalid {
			return "", identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		plan, err := p.declare(registry)
		if err != nil {
			return "", err
		}
		if p.plan, err = coord.PrepareFeaturePreparationPlan(p.command, plan); err != nil {
			return "", err
		}
		out, err := coord.ExecutePreparedFeature(ctx, p.command, p.plan)
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			if err != nil && out.Outcome == 0 {
				return "", err
			}
			return "", identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
	}
	return p.receiptOutcome(ctx, s.login.start.router.pool.Raw())
}

const ssoOrganizationDeletionRemovedReceiptsSQL = `SELECT tenant_id,user_id,callback_command_id,attempt_command_id,
 token_version::text,attempt_generation::text,intent_digest,outcome,local_erased
FROM sso_providers.provider_grant_revocation_receipts
WHERE tenant_id=$1 AND callback_command_id=decode(translate($2::text,'-_','+/')||'==','base64')
 AND attempt_purpose='identity.sso.organization-deletion.revoke-grant'`

// replayRemoved returns the receipt of this deletion's attempt for a grant
// that is gone or erased. The attempt identity binds the deletion, so
// another deletion's receipt never matches.
func (s *SSOOrganizationDeletionRevocation) replayRemoved(ctx context.Context, scope SSOOrganizationDeletionScope, callback identity.CommandID) (ProviderGrantRevocationOutcome, bool, error) {
	rows, err := s.login.start.router.pool.Raw().Query(ctx, ssoOrganizationDeletionRemovedReceiptsSQL, string(scope.TenantID), string(callback))
	if err != nil {
		return "", false, storeError(ctx, err)
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanProviderGrantRevocationReceipt(rows)
		if err != nil {
			return "", false, storeError(ctx, err)
		}
		intent := ssoOrganizationDeletionRevokeIntent(scope, callback, r.Version)
		if r.Attempt == ssoOrganizationDeletionRevokeAttempt(intent) && r.IntentDigest == intent && r.Callback == callback {
			return r.Outcome, true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, storeError(ctx, err)
	}
	return "", false, nil
}

func ssoOrganizationDeletionRevokeIntent(scope SSOOrganizationDeletionScope, callback identity.CommandID, version uint64) [32]byte {
	return sha256.Sum256([]byte("sso-organization-deletion-revoke-v1\x00" + string(scope.TenantID) + "\x00" + string(scope.CascadeID) + "\x00" +
		strconv.FormatUint(scope.Generation, 10) + "\x00" + string(callback) + "\x00" + strconv.FormatUint(version, 10)))
}

// ssoOrganizationDeletionRevokeAttempt is the one deterministic attempt per
// deletion, grant and token version: a replay finds the same command.
func ssoOrganizationDeletionRevokeAttempt(intent [32]byte) identity.CommandID {
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(intent[:16]))
}

type ssoOrganizationDeletionRevokePhase struct {
	owner    *SSOOrganizationDeletionRevocation
	scope    SSOOrganizationDeletionScope
	cascade  []byte
	grant    providerLoginStoredTokenBinding
	digest   [32]byte
	endpoint string
	intent   [32]byte
	binding  identity.CommandBinding
	command  identity.Command
	plan     kernel.CommandPlan
}

var _ kernel.FeatureAdmissionPreparationContributor = (*ssoOrganizationDeletionRevokePhase)(nil)
var _ kernel.FeatureCommitContributor = (*ssoOrganizationDeletionRevokePhase)(nil)

func (s *SSOOrganizationDeletionRevocation) admit(ctx context.Context, scope SSOOrganizationDeletionScope, cascade []byte, callback identity.CommandID) (*ssoOrganizationDeletionRevokePhase, error) {
	start := s.login.start
	grant, ciphertext, err := scanProviderGrantRevocationGrant(ctx, refusedWhenAbsent{start.router.pool.Raw().QueryRow(ctx, ssoOrganizationDeletionGrantReadSQL,
		string(scope.TenantID), string(callback), scope.OrganizationID)})
	defer clear(ciphertext)
	if err != nil {
		return nil, err
	}
	endpoint := s.endpoints[providerLoginProfileKey{organization.ID(grant.Organization), sso.ProviderID(grant.Provider)}]
	if endpoint == "" || grant.Organization != scope.OrganizationID || grant.Account.TenantID != scope.TenantID {
		return nil, sso.ErrForbidden
	}
	// Refuse a grant outside an admitted deletion before the command starts,
	// where the refusal is still definite; the Work checks it again.
	var admitted bool
	if err := start.router.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization.deletion_cascades
 WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::text::numeric)`,
		string(scope.TenantID), scope.OrganizationID, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&admitted); err != nil {
		return nil, storeError(ctx, err)
	}
	if !admitted {
		return nil, sso.ErrForbidden
	}
	p := &ssoOrganizationDeletionRevokePhase{owner: s, scope: scope, cascade: cascade, grant: grant,
		digest: sha256.Sum256(ciphertext), endpoint: endpoint}
	p.intent = ssoOrganizationDeletionRevokeIntent(scope, callback, grant.Version)
	id := ssoOrganizationDeletionRevokeAttempt(p.intent)
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return nil, sso.ErrUnavailable
	}
	op := p.operation()
	p.binding = identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, UserID: grant.Account.UserID,
		ActorID: s.actor, ActorKind: authorization.SubjectServiceAccount, PolicyID: start.config.PolicyID, PolicyVersion: start.policyVersion,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(callback), CorrelationID: string(scope.CascadeID)}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	fields := []identity.FeatureField{
		text("organization-deletion.cascade", string(scope.CascadeID)),
		text("organization-deletion.generation", strconv.FormatUint(scope.Generation, 10)),
		text("provider.organization", grant.Organization), text("provider.id", grant.Provider),
		text("provider.grant-version", strconv.FormatUint(grant.Version, 10)),
		revokeBytes("provider.grant-ciphertext-sha256", p.digest[:]),
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields})
	if err != nil {
		return nil, providerError(ctx, err)
	}
	return p, nil
}

func (*ssoOrganizationDeletionRevokePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.organization-deletion-revocation", Version: 1}
}

func (p *ssoOrganizationDeletionRevokePhase) operation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: ssoOrganizationDeletionRevokeOperation,
		SchemaID: ssoOrganizationDeletionRevokeOperation + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (p *ssoOrganizationDeletionRevokePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *ssoOrganizationDeletionRevokePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (*ssoOrganizationDeletionRevokePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: providerGrantRevocationSettled, BeforeVersion: 0, AfterVersion: 1}
}

func (p *ssoOrganizationDeletionRevokePhase) coordinator() (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	start := p.owner.login.start
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{start.directory, auditing, lifecycle, p})
	if err != nil {
		return nil, nil, err
	}
	coord, err := kernel.NewCoordinator(start.router.pool, registry, start.config.Coordinator)
	return coord, registry, err
}

func (p *ssoOrganizationDeletionRevokePhase) caller() authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.owner.login.start.policyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Action: authorization.Action(b.OperationID),
		Subject:  authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(b.ActorID)},
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)},
	}}
}

func (p *ssoOrganizationDeletionRevokePhase) queryCommand(ctx context.Context, c *kernel.Coordinator) (kernel.CommandRecord, error) {
	b := p.binding
	record, err := c.QueryCommand(ctx, identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID,
		ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, p.caller())
	if record.Binding.CommandID != "" && (record.Binding != b || record.Feature == nil || *record.Feature != p.operation()) {
		return kernel.CommandRecord{}, identity.ForbiddenError{}
	}
	return record, err
}

// The audit names the service actor and the deletion it serves.
func (p *ssoOrganizationDeletionRevokePhase) declare(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, feature, lifecycle := p.binding, p.registration(), p.lifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "sso-organization-deletion-revoke-declaration", nil }})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{Action: ssoOrganizationDeletionRevokeOperation, OccurredAt: p.owner.login.start.router.config.Clock.Now().UTC(),
		Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: ssoOrganizationDeletionRevocationSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{
			"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "retention.class": "protected",
			"aggregate.type": ssoOrganizationDeletionRevocationSubject, "aggregate.id": b.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "1",
			"organization_deletion.organization": p.scope.OrganizationID,
			"organization_deletion.cascade":      string(p.scope.CascadeID),
			"organization_deletion.generation":   strconv.FormatUint(p.scope.Generation, 10),
		}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, feature.Operation, ssoOrganizationDeletionRevocationSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: ssoOrganizationDeletionRevocationSubject, Feature: &feature, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: ssoOrganizationDeletionRevokeOperation, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
			RetentionPolicyVersion: p.owner.login.start.config.AuditRetentionPolicyVersion, RequiredRecordCount: 1, Required: true,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384}}}, nil
}

func (p *ssoOrganizationDeletionRevokePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command {
		return identity.ForbiddenError{}
	}
	if plan.Feature != nil && (*plan.Feature != p.registration() || plan.SubjectType != ssoOrganizationDeletionRevocationSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle()) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *ssoOrganizationDeletionRevokePhase) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	if plan.Feature == nil || plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil {
		return identity.ForbiddenError{}
	}
	return p.ValidateFeatureCommand(command, plan)
}

func (p *ssoOrganizationDeletionRevokePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	return p.requireCurrent(ctx, w, command)
}

func (p *ssoOrganizationDeletionRevokePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	return p.requireCurrent(ctx, w, command)
}

// ssoOrganizationDeletionAdmittedSQL holds the admitted deletion of the
// grant's organization; its cascade row exists while the deletion is pending
// or committed.
const ssoOrganizationDeletionAdmittedSQL = `SELECT true FROM organization.deletion_cascades
 WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::text::numeric FOR SHARE`

const ssoOrganizationDeletionFencePurposeSQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid=pg_catalog.to_regclass('sso_providers.provider_grant_fences') AND conname='provider_grant_fences_attempt_purpose_check'
 AND position('identity.sso.organization-deletion.revoke-grant' IN pg_catalog.pg_get_constraintdef(oid))>0)`

// requireCurrent refuses a grant outside an admitted deletion of its own
// organization, and holds the exact installed provider credential the
// revocation authenticates with.
func (p *ssoOrganizationDeletionRevokePhase) requireCurrent(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.ValidateFeatureCommand(command, kernel.CommandPlan{}); err != nil {
		return err
	}
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.registration() || life != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	for _, check := range []struct {
		sql  string
		args []any
	}{
		{ssoOrganizationDeletionAdmittedSQL, []any{string(p.scope.TenantID), p.scope.OrganizationID, string(p.scope.CascadeID), strconv.FormatUint(p.scope.Generation, 10)}},
		{providerGrantRevocationEpochSQL, providerGrantRevocationEpochArgs(p.grant)},
		// The fence must accept this attempt's purpose; checking it here,
		// before the send, keeps a missing migration a definite refusal.
		{ssoOrganizationDeletionFencePurposeSQL, nil},
	} {
		rows, err := w.Query(ctx, check.sql, check.args...)
		if err != nil {
			return err
		}
		var present bool
		valid := rows.Next() && rows.Scan(&present) == nil && present && !rows.Next()
		readErr := rows.Err()
		rows.Close()
		if readErr != nil {
			return readErr
		}
		if !valid {
			return identity.ForbiddenError{}
		}
	}
	return ctx.Err()
}

func (p *ssoOrganizationDeletionRevokePhase) PrepareFeatureAdmission(ctx context.Context, command identity.Command) (kernel.FeaturePreparationAdmission, error) {
	return p, p.ValidateFeatureCommand(command, kernel.CommandPlan{})
}

func (p *ssoOrganizationDeletionRevokePhase) RestoreFeatureAdmission(ctx context.Context, command identity.Command, generation uint64, ciphertext []byte) (kernel.FeaturePreparationAdmission, error) {
	_, _, err := p.RestoreFeaturePreparation(ctx, command, generation, ciphertext)
	return p, err
}

func (*ssoOrganizationDeletionRevokePhase) Check(ctx context.Context) error {
	if ctx == nil {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}

func (*ssoOrganizationDeletionRevokePhase) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// Generate claims the grant's one-time fence and sends the revocation with
// the installed credential. The sealed outcome is settled in Work.
func (p *ssoOrganizationDeletionRevokePhase) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	start := p.owner.login.start
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	grant, ciphertext, err := scanProviderGrantRevocationGrant(ctx, start.router.pool.Raw().QueryRow(ctx, ssoOrganizationDeletionGrantReadSQL,
		string(p.scope.TenantID), string(p.grant.Callback), p.scope.OrganizationID))
	defer clear(ciphertext)
	if err != nil || sha256.Sum256(ciphertext) != p.digest || grant.Version != p.grant.Version {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outcomeContext(generation)
	if err != nil {
		return nil, err
	}
	transport := p.owner.login.profiles[providerLoginProfileKey{organization.ID(grant.Organization), sso.ProviderID(grant.Provider)}]
	outcome, err := start.revokeProviderGrantWithInstalledCredential(ctx, grant, ciphertext, p.binding.CommandID, generation, transport, p.endpoint, p.owner.send, ssoOrganizationDeletionRevokeOperation)
	if err != nil {
		return nil, err
	}
	return p.owner.outcomes.seal(ctx, aad, []byte(outcome), 4096)
}

func (p *ssoOrganizationDeletionRevokePhase) outcomeContext(generation uint64) (envelope.Context, error) {
	if generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return envelope.NewContext(map[string]string{
		"profile": "sso-organization-deletion-revoke-outcome-v1", "tenant": string(p.binding.TenantID),
		"attempt": string(p.binding.CommandID), "grant": p.binding.RecordID, "generation": strconv.FormatUint(generation, 10),
		"intent": base64.RawURLEncoding.EncodeToString(p.intent[:]),
	})
}

func (p *ssoOrganizationDeletionRevokePhase) openOutcome(ctx context.Context, g uint64, ciphertext []byte) (providerGrantRevocationReceipt, error) {
	aad, err := p.outcomeContext(g)
	if err != nil {
		return providerGrantRevocationReceipt{}, err
	}
	wire, err := p.owner.outcomes.open(ctx, aad, ciphertext, 4096, 12)
	defer clear(wire)
	if err != nil {
		return providerGrantRevocationReceipt{}, err
	}
	outcome := providerGrantRevocationOutcome(string(wire))
	r := providerGrantRevocationReceipt{Tenant: p.binding.TenantID, User: p.binding.UserID, Callback: p.grant.Callback,
		Attempt: p.binding.CommandID, Version: p.grant.Version, Generation: g, IntentDigest: p.intent,
		Outcome: outcome, LocalErased: outcome == providerGrantAcknowledged}
	if !r.valid() {
		return providerGrantRevocationReceipt{}, identity.ForbiddenError{}
	}
	return r, nil
}

func (p *ssoOrganizationDeletionRevokePhase) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, ciphertext []byte) (identity.Command, kernel.CommandPlan, error) {
	if err := p.ValidateFeatureCommand(command, p.plan); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	if _, err := p.openOutcome(ctx, generation, ciphertext); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	return command, p.plan, nil
}

// ApplyFeature settles the sealed outcome into its receipt. An acknowledged
// revocation removes the local token set; any other outcome keeps it for the
// organization deletion consumer to erase.
func (p *ssoOrganizationDeletionRevokePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireCurrent(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	defer clear(wire)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	receipt, err := p.openOutcome(ctx, generation, wire)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := settleProviderGrantRevocation(ctx, w, receipt, p.digest, ssoOrganizationDeletionRevokeOperation); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

func (p *ssoOrganizationDeletionRevokePhase) matchesReceipt(r providerGrantRevocationReceipt) bool {
	b := p.binding
	return r.valid() && r.Tenant == b.TenantID && r.User == b.UserID && r.Callback == p.grant.Callback &&
		r.Attempt == b.CommandID && r.Version == p.grant.Version && r.IntentDigest == p.intent
}

func (p *ssoOrganizationDeletionRevokePhase) receiptOutcome(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (ProviderGrantRevocationOutcome, error) {
	attempt, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	r, err := scanProviderGrantRevocationReceipt(q.QueryRow(ctx, readProviderGrantRevocationReceiptSQL, string(p.binding.TenantID), string(p.binding.UserID), attempt))
	if err != nil || !p.matchesReceipt(r) {
		return "", identity.UnavailableError{}
	}
	return r.Outcome, nil
}

func (p *ssoOrganizationDeletionRevokePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.registration() || life != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	attempt, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	rows, err := w.Query(ctx, readProviderGrantRevocationReceiptSQL, string(b.TenantID), string(b.UserID), attempt)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		return kernel.RecoveryUnknown, rows.Err()
	}
	r, err := scanProviderGrantRevocationReceipt(rows)
	if err != nil || !p.matchesReceipt(r) || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return kernel.RecoveryCommitted, nil
}

// refusedWhenAbsent refuses a grant that is absent from the deletion's
// organization definitely, instead of as unavailable.
type refusedWhenAbsent struct{ row pgx.Row }

func (r refusedWhenAbsent) Scan(dest ...any) error {
	if err := r.row.Scan(dest...); errors.Is(err, pgx.ErrNoRows) {
		return sso.ErrForbidden
	} else if err != nil {
		return err
	}
	return nil
}
