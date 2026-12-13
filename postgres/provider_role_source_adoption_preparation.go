package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

type providerRoleSourceAdoptionPhase struct {
	service     *ProviderRoleSourceAdoptionService
	request     ProviderRoleSourceAdoptionRequest
	admission   providerAdmission
	intent      identity.RequestIntent
	binding     identity.CommandBinding
	command     identity.Command
	counter     kernel.CommandCounterPlan
	registry    *kernel.ContributorRegistry
	coordinator *kernel.Coordinator
	commitment  [32]byte
	generation  uint64
	outputHash  [32]byte
}

var _ kernel.FeaturePreparationContributor = (*providerRoleSourceAdoptionPhase)(nil)
var _ kernel.RequestKeyRecoveryContributor = (*providerRoleSourceAdoptionPhase)(nil)
var _ kernel.FeatureCommitContributor = (*providerRoleSourceAdoptionPhase)(nil)

func providerRoleSourceAdoptionOperation() identity.FeatureOperation {
	// The shipped risk catalog owns provider.update's privileged budget.
	// A separate immutable schema preserves that budget without pretending this
	// projection-only command is the disabled-provider metadata transition.
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider.update", SchemaID: "sso-enabled-role-source-adoption-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSnapshotImport}
}

func (p *providerRoleSourceAdoptionPhase) lifecycle() kernel.LifecyclePlan {
	// This is the organization's absent-local source projection adopting its
	// authoritative provider generation, not a new provider version. Native
	// FeatureVersionSnapshotImport requires and Work fences source absence.
	return kernel.LifecyclePlan{EventType: "sso.provider_role_source_adopted.v1", BeforeVersion: 0, AfterVersion: p.request.ExpectedVersion}
}

func (*providerRoleSourceAdoptionPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.provider-role-source-adoption", Version: 1}
}

func (*providerRoleSourceAdoptionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{providerRoleSourceAdoptionOperation()}
}

func (p *providerRoleSourceAdoptionPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: providerRoleSourceAdoptionOperation()}
}

type storedProviderRoleSourceAdoption struct {
	Binding         providerStoredBinding
	Organization    string
	ProviderVersion uint64
	MappingVersion  uint64
}

type providerRoleSourceAdoptionAdmission struct {
	Status       identity.UserStatusRecord
	Organization organization.CredentialAuthorityObservation
	Started      time.Time
	Verified     time.Time
	Until        time.Time
	Network      string
}

func (p *providerRoleSourceAdoptionPhase) requestContext(key kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	native := p.service.provider
	bound, err := p.admission.session.Session.Bindings()
	if err != nil || key.Namespace != native.config.RequestKeys.Namespace || key.Scope.TenantID != bound.TenantID || key.Scope.ActorID != identity.ActorID(bound.UserID) || key.Scope.ActorKind != authorization.SubjectUser || key.Scope.Method != "POST" || key.Scope.RouteID != providerRoleSourceAdoptionOperation().OperationID || key.Feature != p.registration() || key.PolicyVersion != native.config.PolicyVersion || key.Admission.CommandID == "" || key.IntentDigest == ([32]byte{}) {
		return envelope.Context{}, sso.ErrForbidden
	}
	frame, err := json.Marshal(struct {
		Namespace    string
		Scope        kernel.RequestKeyScope
		Admission    kernel.RequestKeyAdmission
		Feature      kernel.FeatureRegistration
		Policy       uint64
		Intent       [32]byte
		Organization string
		PolicyID     string
	}{key.Namespace, key.Scope, key.Admission, key.Feature, key.PolicyVersion, key.IntentDigest, native.updateOrganization, native.config.PolicyID})
	if err != nil {
		return envelope.Context{}, sso.ErrInvalidInput
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"owner": "sso/provider-role-source-adoption", "phase": "request", "binding": hex.EncodeToString(digest[:])})
}

func (p *providerRoleSourceAdoptionPhase) cryptography() *ProviderContributor {
	return &ProviderContributor{service: p.service.provider}
}

func (p *providerRoleSourceAdoptionPhase) PrepareRequestKey(ctx context.Context, key kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	want, _ := p.intent.Fields()
	got, valid := intent.Fields()
	if !valid || !reflect.DeepEqual(want, got) {
		return nil, sso.ErrForbidden
	}
	aad, err := p.requestContext(key)
	if err != nil {
		return nil, err
	}
	var installed bool
	if err := p.service.provider.pool.Raw().QueryRow(ctx, providerRoleSourceAdoptionGuardSQL).Scan(&installed); err != nil || !installed {
		return nil, sso.ErrUnavailable
	}
	native := p.service.provider
	a := p.admission
	bound, _ := a.session.Session.Bindings()
	op := providerRoleSourceAdoptionOperation()
	p.binding = identity.CommandBinding{CommandID: key.Admission.CommandID, TenantID: bound.TenantID, UserID: bound.UserID, ActorID: identity.ActorID(bound.UserID), ActorKind: authorization.SubjectUser, RecordID: p.request.ProviderID, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: native.config.PolicyID, PolicyVersion: native.config.PolicyVersion, CorrelationID: string(key.Admission.CommandID)}
	frame, err := json.Marshal(struct {
		Intent    [32]byte
		Selection storedProviderRoleSourceAdoption
		Admission providerRoleSourceAdoptionAdmission
	}{key.IntentDigest, p.stored(p.binding), providerRoleSourceAdoptionAdmission{a.status, a.organization, a.started, a.verified, a.until, native.network}})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	p.commitment = sha256.Sum256(frame)
	fields, err := sessionpg.OriginalSessionFields(a.session.Session)
	if err != nil {
		return nil, sso.ErrForbidden
	}
	fields = append(fields, identity.FeatureField{Name: "provider.role-source.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.commitment[:]}})
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields}, native.authentication.Bearer)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	p.command, p.counter, err = native.config.Counters.PrepareCommandCounters(command, risk.Subject{Actor: string(bound.UserID), Resource: p.request.ProviderID, Network: native.network}, a.verified)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	plain, err := json.Marshal(p.stored(p.binding))
	defer clear(plain)
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return p.cryptography().seal(ctx, aad, plain)
}

func (p *providerRoleSourceAdoptionPhase) stored(binding identity.CommandBinding) storedProviderRoleSourceAdoption {
	return storedProviderRoleSourceAdoption{providerStoredBinding(binding), p.service.provider.updateOrganization, p.request.ExpectedVersion, p.request.MappingVersion}
}

func (p *providerRoleSourceAdoptionPhase) RestoreRequestKey(ctx context.Context, key kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	aad, err := p.requestContext(key)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	plain, err := p.cryptography().open(ctx, aad, wire, 4096)
	defer clear(plain)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	var saved storedProviderRoleSourceAdoption
	if json.Unmarshal(plain, &saved) != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	canonical, _ := json.Marshal(saved)
	defer clear(canonical)
	if !bytes.Equal(canonical, plain) {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	binding := identity.CommandBinding(saved.Binding)
	if saved != p.stored(binding) {
		return identity.CommandBinding{}, sso.ErrConflict
	}
	native := p.service.provider
	if binding.ValidateFor(providerRoleSourceAdoptionOperation()) != nil || binding.CommandID != key.Admission.CommandID || binding.TenantID != key.Scope.TenantID || binding.UserID != identity.UserID(key.Scope.ActorID) || binding.ActorID != key.Scope.ActorID || binding.ActorKind != key.Scope.ActorKind || binding.RecordID != p.request.ProviderID || binding.PolicyID != native.config.PolicyID || binding.PolicyVersion != key.PolicyVersion || binding.CorrelationID != string(binding.CommandID) {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	return binding, nil
}

func (p *providerRoleSourceAdoptionPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p.service == nil || command != p.command || p.binding.ValidateFor(providerRoleSourceAdoptionOperation()) != nil || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != "sso_provider_role_source" || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || plan.CommandCounters == nil || *plan.CommandCounters != p.counter || len(plan.Audits) != 1 || plan.Audits[0].EventType != providerRoleSourceAdoptionOperation().OperationID || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].RetentionClass != "protected" || plan.Capability != nil || plan.CapabilityIssuance != nil || plan.OTP != nil || plan.Delivery != nil {
		return sso.ErrInvalidInput
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != providerRoleSourceAdoptionOperation() {
		return sso.ErrInvalidInput
	}
	for _, field := range spec.Fields {
		if field.Name == "provider.role-source.intent" && field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, p.commitment[:]) {
			return nil
		}
	}
	return sso.ErrInvalidInput
}

func (p *providerRoleSourceAdoptionPhase) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(command, plan)
}

func (p *providerRoleSourceAdoptionPhase) plan(final bool) (kernel.CommandPlan, error) {
	binding, operation := p.binding, providerRoleSourceAdoptionOperation()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, sso.ErrUnavailable
	}
	version := strconv.FormatUint(p.request.ExpectedVersion, 10)
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.admission.verified, Action: operation.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "sso_provider_role_source", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": "sso_provider_role_source", "aggregate.id": binding.RecordID, "aggregate.before_version": "0", "aggregate.after_version": version, "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, sso.ErrInvalidInput
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "sso_provider_role_source", record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := p.registration()
	lifecycle := p.lifecycle()
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: "sso_provider_role_source", Lifecycle: &lifecycle, CommandCounters: &p.counter, Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	if final {
		return p.coordinator.PrepareCommandPlan(binding, p.command, plan)
	}
	return p.coordinator.PrepareFeaturePreparationPlan(p.command, plan)
}

func (p *providerRoleSourceAdoptionPhase) outputContext(generation uint64) (envelope.Context, error) {
	return envelope.NewContext(map[string]string{"owner": "sso/provider-role-source-adoption", "phase": "output", "command": string(p.binding.CommandID), "commitment": hex.EncodeToString(p.commitment[:]), "generation": strconv.FormatUint(generation, 10)})
}

type providerRoleSourceAdoptionOutput struct {
	Generation uint64
	Commitment [32]byte
}

func (p *providerRoleSourceAdoptionPhase) GenerateFeaturePreparation(ctx context.Context, command identity.Command, generation uint64) ([]byte, error) {
	if command != p.command || generation == 0 || p.generation != 0 {
		return nil, sso.ErrInvalidInput
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(providerRoleSourceAdoptionOutput{generation, p.commitment})
	defer clear(plain)
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return p.cryptography().seal(ctx, aad, plain)
}

func (p *providerRoleSourceAdoptionPhase) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if command != p.command || generation == 0 {
		return identity.Command{}, kernel.CommandPlan{}, sso.ErrInvalidInput
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	plain, err := p.cryptography().open(ctx, aad, wire, 1024)
	defer clear(plain)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	var output providerRoleSourceAdoptionOutput
	if json.Unmarshal(plain, &output) != nil || output.Generation != generation || output.Commitment != p.commitment {
		return identity.Command{}, kernel.CommandPlan{}, sso.ErrUnavailable
	}
	p.generation, p.outputHash = generation, sha256.Sum256(wire)
	plan, err := p.plan(true)
	return p.command, plan, err
}
