package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// BreakGlassConsumeCanonicalConfig opts one native consumer into the existing
// canonical POST mapping. Install the native request-key, preparation and expiry
// migrations first; use a distinct deployment namespace and retain its lookup,
// fingerprint and wrapping keys. No client retry key or journal is introduced.
type BreakGlassConsumeCanonicalConfig struct {
	RequestKeys  kernel.RequestKeyConfig
	Envelope     *envelope.Service
	KeyReference string
}

// BreakGlassConsumeCanonicalResult retains the exact original native outcome.
// Consume carries reveal-once delivery only for this invocation's fresh,
// acknowledged commit. Historical, pending and unknown results never recreate
// credentials or grant permission to execute or change enforcement.
type BreakGlassConsumeCanonicalResult struct {
	Receipt identity.CommandResult
	Consume BreakGlassConsumeResult
}

// BreakGlassConsumeCanonicalService borrows one configured native consumer and
// its pool. Original grant plus isolated-cookie authentication remains native;
// mapping and recovery remain with the existing kernel. Dependencies must
// outlive the service and support bounded concurrent calls.
type BreakGlassConsumeCanonicalService struct {
	native *BreakGlassConsumeService
	config BreakGlassConsumeCanonicalConfig
}

// NewBreakGlassConsumeCanonicalService validates local composition only. It
// performs no reads, command allocation, reservation or credential generation.
// Selecting it does not change the direct native CommandID API.
func NewBreakGlassConsumeCanonicalService(native *BreakGlassConsumeService, config BreakGlassConsumeCanonicalConfig) (*BreakGlassConsumeCanonicalService, error) {
	if native == nil || native.directory == nil || native.config.Issuer == nil ||
		native.config.Coordinator.QueryPolicy == nil || config.Envelope == nil || !providerID(config.KeyReference) ||
		config.RequestKeys.Policy.PolicyVersion != native.config.PolicyVersion {
		return nil, sso.ErrInvalidInput
	}
	s := &BreakGlassConsumeCanonicalService{native: native, config: config}
	owner := &breakGlassConsumeCanonicalOwner{breakGlassConsumePhase: &breakGlassConsumePhase{owner: native}, service: s}
	owner.registered = owner
	if _, err := s.coordinator(owner); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return s, nil
}

// Consume authenticates the original scoped grant and browser flow before
// resolving their stable server-selected command. Only the acknowledged new
// mapping winner can call native preparation and execution. All other calls
// reconcile or fence that same original through the kernel; absence alone is
// unknown, never permission to retry effects. A consumed or expired original
// may terminal-deny authentication without disclosing its receipt. No caller
// command or retry key is accepted. Proof and cookie are borrowed only during
// this call and never enter retained custody or diagnostics.
func (s *BreakGlassConsumeCanonicalService) Consume(ctx context.Context, r BreakGlassConsumeObservationRequest) (BreakGlassConsumeCanonicalResult, error) {
	out, err := s.consumeNative(ctx, r)
	return out, sso.BreakGlassConsumeV1Error(err)
}

// consumeNative is Consume before its error is mapped onto the v1 variant.
func (s *BreakGlassConsumeCanonicalService) consumeNative(ctx context.Context, r BreakGlassConsumeObservationRequest) (out BreakGlassConsumeCanonicalResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = BreakGlassConsumeCanonicalResult{}, sso.ErrUnavailable
		}
	}()
	if s == nil || s.native == nil || s.native.directory == nil || ctx == nil ||
		!providerID(string(r.TenantID)) || !providerID(string(r.OrganizationID)) ||
		r.Origin != s.native.config.Origin || r.PolicyVersion == 0 || r.PolicyVersion == ^uint64(0) || r.Cookie == (session.Token{}) {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParsePreAuthTransactionID(string(r.PreAuthID)); err != nil {
		return out, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config.MaximumDuration)
	defer cancel()
	original, err := s.native.readBreakGlassConsumeOriginal(ctx, r)
	if err != nil {
		return out, err
	}
	if _, err := original.observation(s.native.config.Coordinator.QueryPolicy.Clock.Now()); err != nil {
		return out, err
	}
	owner := &breakGlassConsumeCanonicalOwner{breakGlassConsumePhase: &breakGlassConsumePhase{owner: s.native},
		service: s, original: original, tenant: r.TenantID, origin: r.Origin}
	owner.registered = owner
	owner.intent, err = owner.requestIntent()
	if err != nil {
		return out, err
	}
	selectorBytes, err := owner.selectorBytes()
	if err != nil {
		return out, err
	}
	selector, err := kernel.NewCanonicalRequestKey(selectorBytes)
	clear(selectorBytes)
	if err != nil {
		return out, providerError(ctx, err)
	}
	coordinator, err := s.coordinator(owner)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	scope := owner.scope()
	prepared, wire, err := coordinator.ResolvePreparedCanonicalRequest(ctx, scope, selector, nil, owner.intent,
		s.decision(r.TenantID, "identity.request-admission", scope.RouteID), owner.registration(), owner)
	defer clear(wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	binding, deadline, err := owner.RestoreRequestKeyExpiry(ctx, prepared, wire)
	if err != nil {
		return out, providerError(ctx, err)
	}
	var consumed BreakGlassConsumeResult
	if owner.candidate == binding {
		phase, prepareErr := s.native.prepareBreakGlassConsume(ctx, BreakGlassConsumeRequest{TenantID: r.TenantID,
			OrganizationID: r.OrganizationID, PolicyVersion: r.PolicyVersion, Origin: r.Origin,
			Proof: r.Proof, CommandID: binding.CommandID, PreAuthID: r.PreAuthID, Cookie: r.Cookie})
		if prepareErr != nil {
			return out, prepareErr
		}
		if phase.binding != binding || phase.intent.IssuanceCommandID != original.issue ||
			phase.original != original.original || phase.proof != original.proof ||
			!s.native.config.Coordinator.QueryPolicy.Clock.Now().Before(deadline) {
			return out, sso.ErrForbidden
		}
		owner.breakGlassConsumePhase = phase
		phase.registered = owner
		out.Receipt, err = s.native.commitBreakGlassConsume(ctx, phase)
		consumed, err = s.native.breakGlassConsumeResult(ctx, phase, out.Receipt, err)
	} else {
		out.Receipt, err = coordinator.ExpirePreparedFeatureCommand(ctx, providerRecovery(binding),
			s.decision(r.TenantID, "identity.user", string(binding.UserID)), owner.registration(), owner)
	}
	if out.Receipt.Binding.CommandID == "" {
		if err == nil {
			err = sso.ErrUnavailable
		}
		return BreakGlassConsumeCanonicalResult{}, providerError(ctx, err)
	}
	return canonicalBreakGlassConsumeResult(binding, r.PolicyVersion, out.Receipt, consumed, providerError(ctx, err))
}

type breakGlassConsumeCanonicalOwner struct {
	*breakGlassConsumePhase
	service   *BreakGlassConsumeCanonicalService
	original  breakGlassConsumeOriginal
	tenant    identity.TenantID
	origin    string
	intent    identity.RequestIntent
	candidate identity.CommandBinding
}

type breakGlassConsumeCanonicalStored struct {
	Binding  providerStoredBinding
	Deadline time.Time
}

var _ kernel.RequestKeyExpiryContributor = (*breakGlassConsumeCanonicalOwner)(nil)
var _ kernel.SSOBreakGlassConsumptionContributor = (*breakGlassConsumeCanonicalOwner)(nil)

func (*breakGlassConsumeCanonicalOwner) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: kernel.SSOBreakGlassConsumeDescriptor(), Operation: kernel.SSOBreakGlassConsumeOperation()}
}

func (p *breakGlassConsumeCanonicalOwner) scope() kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.tenant, ActorID: p.service.native.config.ActorID,
		ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: kernel.SSOBreakGlassConsumeOperation().OperationID}
}

func (p *breakGlassConsumeCanonicalOwner) selectorBytes() ([]byte, error) {
	scope := p.original.original.Scope
	return json.Marshal(struct {
		Tenant, Organization, Recipient, Capability, Issuance, PreAuth string
	}{string(p.tenant), scope.OrganizationID, string(scope.RecipientID), scope.CapabilityID,
		string(p.original.issue), string(p.original.original.Transaction.Binding.ID)})
}

func (p *breakGlassConsumeCanonicalOwner) requestIntent() (identity.RequestIntent, error) {
	if p == nil || p.service == nil || p.service.native == nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	scope, flow, config := p.original.original.Scope, p.original.original.Transaction.Binding, p.service.native.config
	if !providerID(string(p.tenant)) || scope.Validate() != nil || p.original.proof.CapabilityID != scope.CapabilityID ||
		flow.Intent.TenantID != p.tenant || p.origin != config.Origin || flow.Intent.Origin != p.origin ||
		flow.Intent.PolicyID != config.PolicyID || flow.Intent.PolicyVersion != config.PolicyVersion ||
		p.original.grantIssuedAt.IsZero() || !p.original.proof.ExpiresAt.After(p.original.grantIssuedAt) ||
		flow.IssuedAt.IsZero() || !flow.ExpiresAt.After(flow.IssuedAt) {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(p.original.issue)); err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParsePreAuthTransactionID(string(flow.ID)); err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseSubjectID(scope.CapabilityID); err != nil {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		text("tenant", string(p.tenant)), text("organization", scope.OrganizationID), text("recipient", string(scope.RecipientID)),
		text("capability", scope.CapabilityID), text("issuance", string(p.original.issue)), text("preauth", string(flow.ID)),
		text("organization-policy", strconv.FormatUint(scope.PolicyVersion, 10)), text("origin", p.origin),
		text("service-actor", string(config.ActorID)), text("policy-id", config.PolicyID), text("key-reference", p.service.config.KeyReference),
		text("grant-issued", p.original.grantIssuedAt.UTC().Format(time.RFC3339Nano)),
		text("grant-expires", p.original.proof.ExpiresAt.UTC().Format(time.RFC3339Nano)),
		text("flow-issued", flow.IssuedAt.UTC().Format(time.RFC3339Nano)), text("flow-expires", flow.ExpiresAt.UTC().Format(time.RFC3339Nano)),
	})
}

func (p *breakGlassConsumeCanonicalOwner) deadline() time.Time {
	expires := p.original.proof.ExpiresAt
	if flow := p.original.original.Transaction.Binding.ExpiresAt; flow.Before(expires) {
		expires = flow
	}
	return expires
}

func (p *breakGlassConsumeCanonicalOwner) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if p == nil || p.service == nil || p.service.native == nil || b.Namespace != p.service.config.RequestKeys.Namespace ||
		b.PolicyVersion != p.service.native.config.PolicyVersion || b.Scope != p.scope() || b.Feature != p.registration() ||
		b.Admission.FingerprintKeyVersion == 0 || b.IntentDigest == ([32]byte{}) {
		return envelope.Context{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, sso.ErrInvalidInput
	}
	intent, err := p.requestIntent()
	if err != nil {
		return envelope.Context{}, err
	}
	fields, ok := intent.Fields()
	if !ok {
		return envelope.Context{}, sso.ErrInvalidInput
	}
	frame, err := json.Marshal(struct {
		Namespace string
		Scope     kernel.RequestKeyScope
		Admission kernel.RequestKeyAdmission
		Feature   kernel.FeatureRegistration
		Policy    uint64
		Intent    [32]byte
		Request   []identity.FeatureField
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest, fields})
	if err != nil {
		return envelope.Context{}, sso.ErrInvalidInput
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"owner": "sso/break-glass-consume", "profile": "canonical-browser-v1", "binding": hex.EncodeToString(digest[:])})
}

func (p *breakGlassConsumeCanonicalOwner) commandBinding(b kernel.RequestKeyPreparationBinding) (identity.CommandBinding, error) {
	if _, err := p.requestContext(b); err != nil {
		return identity.CommandBinding{}, err
	}
	op, scope, config := kernel.SSOBreakGlassConsumeOperation(), p.original.original.Scope, p.service.native.config
	binding := identity.CommandBinding{CommandID: b.Admission.CommandID, TenantID: p.tenant, UserID: scope.RecipientID,
		ActorID: config.ActorID, ActorKind: authorization.SubjectServiceAccount, RecordID: scope.OrganizationID,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, CorrelationID: string(b.Admission.CommandID)}
	if binding.ValidateFor(op) != nil {
		return identity.CommandBinding{}, sso.ErrInvalidInput
	}
	return binding, nil
}

func (p *breakGlassConsumeCanonicalOwner) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	if ctx == nil || p == nil || p.service == nil {
		return nil, sso.ErrInvalidInput
	}
	fields, valid := intent.Fields()
	want, expected := p.intent.Fields()
	if !valid || !expected || !reflect.DeepEqual(fields, want) {
		return nil, sso.ErrInvalidInput
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return nil, err
	}
	binding, err := p.commandBinding(b)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(breakGlassConsumeCanonicalStored{Binding: providerStoredBinding(binding), Deadline: p.deadline().UTC()})
	defer clear(plain)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	wire, err := sealed.MarshalBinary()
	if err == nil {
		p.candidate = binding
	}
	return wire, err
}

func (p *breakGlassConsumeCanonicalOwner) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	binding, _, err := p.RestoreRequestKeyExpiry(ctx, b, wire)
	return binding, err
}

func (p *breakGlassConsumeCanonicalOwner) RestoreRequestKeyExpiry(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, time.Time, error) {
	if ctx == nil || len(wire) == 0 || len(wire) > 16<<10 {
		return identity.CommandBinding{}, time.Time{}, sso.ErrInvalidInput
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return identity.CommandBinding{}, time.Time{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > 8<<10 {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	var stored breakGlassConsumeCanonicalStored
	if json.Unmarshal(plain, &stored) != nil || stored.Deadline.IsZero() || !stored.Deadline.Equal(p.deadline()) {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	binding := identity.CommandBinding(stored.Binding)
	expected, err := p.commandBinding(b)
	if err != nil || binding != expected {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	return binding, stored.Deadline, nil
}

func (s *BreakGlassConsumeCanonicalService) coordinator(owner *breakGlassConsumeCanonicalOwner) (*kernel.Coordinator, error) {
	_, registry, err := s.native.consumeCoordinator(owner)
	if err != nil {
		return nil, err
	}
	return kernel.NewCoordinatorWithCanonicalPostRequestKeys(s.native.pool, registry, s.native.config.Coordinator, s.config.RequestKeys)
}

func (s *BreakGlassConsumeCanonicalService) decision(tenant identity.TenantID, kind, id string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.native.config.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(s.native.config.ActorID)},
		Action: authorization.Action(kernel.SSOBreakGlassConsumeOperation().OperationID), Resource: authorization.Resource{Type: authorization.ResourceType(kind), ID: authorization.ResourceID(id)},
	}}
}

func canonicalBreakGlassConsumeResult(original identity.CommandBinding, version uint64, receipt identity.CommandResult, consume BreakGlassConsumeResult, operationErr error) (BreakGlassConsumeCanonicalResult, error) {
	if receipt.Binding != original || receipt.Validate() != nil {
		return BreakGlassConsumeCanonicalResult{}, sso.ErrUnavailable
	}
	out := BreakGlassConsumeCanonicalResult{Receipt: receipt}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, operationErr
	}
	if receipt.Feature == nil || receipt.Feature.Operation != kernel.SSOBreakGlassConsumeOperation() ||
		receipt.Feature.BeforeVersion != version || receipt.Feature.AfterVersion != version || receipt.AuditEventID == "" {
		return BreakGlassConsumeCanonicalResult{}, sso.ErrUnavailable
	}
	if operationErr != nil {
		return out, operationErr
	}
	if consume.delivery != nil {
		if consume.AuditID != receipt.AuditEventID || consume.delivery.auditID != consume.AuditID ||
			consume.SessionID != consume.delivery.sessionID || !consume.ExpiresAt.Equal(consume.delivery.expires) {
			return BreakGlassConsumeCanonicalResult{}, sso.ErrUnavailable
		}
		out.Consume = consume
	}
	return out, nil
}

func (BreakGlassConsumeCanonicalConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassConsumeCanonicalConfig(redacted)"))
}
func (BreakGlassConsumeCanonicalConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeCanonicalConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeCanonicalConfig) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeCanonicalConfig(redacted)")
}
func (BreakGlassConsumeCanonicalService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassConsumeCanonicalService(redacted)"))
}
func (BreakGlassConsumeCanonicalService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeCanonicalService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeCanonicalService) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeCanonicalService(redacted)")
}
func (BreakGlassConsumeCanonicalResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.postgres.BreakGlassConsumeCanonicalResult(redacted)"))
}
func (BreakGlassConsumeCanonicalResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeCanonicalResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassConsumeCanonicalResult) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.BreakGlassConsumeCanonicalResult(redacted)")
}
