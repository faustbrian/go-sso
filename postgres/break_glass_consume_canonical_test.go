package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
)

func canonicalConsumeCodec(t *testing.T) (*breakGlassConsumeCanonicalOwner, kernel.RequestKeyPreparationBinding) {
	t.Helper()
	native, request, flow, _, issued := consumeObservationFixture(t)
	keys, err := keyring.New(map[string][]byte{"key": bytes.Repeat([]byte{0x41}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	native.config.ActorID = "native-recovery"
	original, err := flow.SSORecoveryBindings()
	if err != nil {
		t.Fatal(err)
	}
	original.Scope.CapabilityID = string(deactivationTestCommandID(t))
	read := breakGlassConsumeOriginal{issue: deactivationTestCommandID(t), original: original,
		grantIssuedAt: issued, proof: kernel.CapabilityPlan{CapabilityID: original.Scope.CapabilityID, ExpiresAt: issued.Add(4 * time.Minute)}}
	service := &BreakGlassConsumeCanonicalService{native: native, config: BreakGlassConsumeCanonicalConfig{Envelope: crypto, KeyReference: "key",
		RequestKeys: kernel.RequestKeyConfig{Namespace: "canonical-consume", Policy: kernel.CommandQueryPolicy{PolicyVersion: native.config.PolicyVersion}}}}
	owner := &breakGlassConsumeCanonicalOwner{breakGlassConsumePhase: &breakGlassConsumePhase{owner: native}, service: service, original: read}
	owner.tenant, owner.origin = request.TenantID, request.Origin
	owner.intent, err = owner.requestIntent()
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.SSOBreakGlassConsumeOperation()
	binding := kernel.RequestKeyPreparationBinding{Namespace: "canonical-consume", Scope: owner.scope(),
		Admission:     kernel.RequestKeyAdmission{CommandID: deactivationTestCommandID(t), FingerprintKeyVersion: 1},
		Feature:       kernel.FeatureRegistration{Contributor: kernel.SSOBreakGlassConsumeDescriptor(), Operation: op},
		PolicyVersion: native.config.PolicyVersion, IntentDigest: [32]byte{0x42}}
	return owner, binding
}

func TestBreakGlassConsumeCanonicalRequiresNativeOwner(t *testing.T) {
	if owner, err := NewBreakGlassConsumeCanonicalService(nil, BreakGlassConsumeCanonicalConfig{}); owner != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("missing native owner enabled canonical consumption", err)
	}
	var owner *BreakGlassConsumeCanonicalService
	if out, err := owner.Consume(t.Context(), BreakGlassConsumeObservationRequest{}); !errors.Is(err, sso.ErrInvalidInput) || out.Receipt.Binding.CommandID != "" || out.Consume.delivery != nil {
		t.Fatal("unconfigured canonical owner exposed an outcome", err)
	}
}

func TestBreakGlassConsumeCanonicalCodecRetainsOriginalWithoutCredential(t *testing.T) {
	owner, binding := canonicalConsumeCodec(t)
	wire, err := owner.PrepareRequestKey(t.Context(), binding, owner.intent)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	restarted := *owner
	restarted.candidate = identity.CommandBinding{}
	restored, deadline, err := restarted.RestoreRequestKeyExpiry(t.Context(), binding, wire)
	wantDeadline := owner.original.proof.ExpiresAt
	if err != nil || restored != owner.candidate || !deadline.Equal(wantDeadline) || restarted.candidate.CommandID != "" {
		t.Fatal("restart lost original command/deadline or gained fresh execution", err)
	}
	if restored.CorrelationID != string(restored.CommandID) || restored.ActorID != owner.service.native.config.ActorID || restored.UserID != owner.original.original.Scope.RecipientID {
		t.Fatal("canonical wrapper replaced native command identity")
	}
	if bytes.Contains(wire, []byte("recipient-a")) || bytes.Contains(wire, []byte("AQEBAQEBAQ")) {
		t.Fatal("native request input escaped its envelope")
	}
	for _, change := range []func(*kernel.RequestKeyPreparationBinding){
		func(b *kernel.RequestKeyPreparationBinding) { b.IntentDigest[0]++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Admission.CommandID = deactivationTestCommandID(t) },
		func(b *kernel.RequestKeyPreparationBinding) { b.Admission.FingerprintKeyVersion++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.ActorID = "other-service" },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectUser },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.TenantID = "other-tenant" },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.Method = "PATCH" },
		func(b *kernel.RequestKeyPreparationBinding) {
			b.Scope.RouteID = kernel.SSOBreakGlassIssueOperation().OperationID
		},
		func(b *kernel.RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Feature.Contributor.Version++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.PolicyVersion++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Namespace += "-other" },
	} {
		changed := binding
		change(&changed)
		if got, err := restarted.RestoreRequestKey(t.Context(), changed, wire); err == nil || got.CommandID != "" {
			t.Fatal("foreign immutable provenance restored original custody")
		}
	}
	for _, change := range []func(*breakGlassConsumeCanonicalOwner){
		func(p *breakGlassConsumeCanonicalOwner) { p.original.original.Scope.OrganizationID += "-other" },
		func(p *breakGlassConsumeCanonicalOwner) { p.original.original.Scope.RecipientID += "-other" },
		func(p *breakGlassConsumeCanonicalOwner) { p.original.original.Scope.PolicyVersion++ },
		func(p *breakGlassConsumeCanonicalOwner) {
			p.original.original.Scope.CapabilityID = string(deactivationTestCommandID(t))
		},
		func(p *breakGlassConsumeCanonicalOwner) { p.original.issue = deactivationTestCommandID(t) },
		func(p *breakGlassConsumeCanonicalOwner) {
			p.original.proof.ExpiresAt = p.original.proof.ExpiresAt.Add(time.Nanosecond)
		},
		func(p *breakGlassConsumeCanonicalOwner) {
			p.original.grantIssuedAt = p.original.grantIssuedAt.Add(time.Nanosecond)
		},
		func(p *breakGlassConsumeCanonicalOwner) {
			p.original.original.Transaction.Binding.ExpiresAt = p.original.original.Transaction.Binding.ExpiresAt.Add(time.Nanosecond)
		},
		func(p *breakGlassConsumeCanonicalOwner) { p.origin = "https://other.example.test" },
	} {
		changed := restarted
		change(&changed)
		if got, err := changed.RestoreRequestKey(t.Context(), binding, wire); err == nil || got.CommandID != "" {
			t.Fatal("changed native input decoded another original command")
		}
	}
	if out, err := restarted.RestoreRequestKey(t.Context(), binding, append([]byte(nil), wire[:len(wire)-1]...)); err == nil || out.CommandID != "" {
		t.Fatal("truncated custody restored original command")
	}
}

func TestBreakGlassConsumeCanonicalCustodyPreservesShorterBrowserDeadline(t *testing.T) {
	owner, binding := canonicalConsumeCodec(t)
	owner.original.proof.ExpiresAt = owner.original.original.Transaction.Binding.ExpiresAt.Add(time.Minute)
	var err error
	owner.intent, err = owner.requestIntent()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := owner.PrepareRequestKey(t.Context(), binding, owner.intent)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	_, deadline, err := owner.RestoreRequestKeyExpiry(t.Context(), binding, wire)
	if err != nil || !deadline.Equal(owner.original.original.Transaction.Binding.ExpiresAt) {
		t.Fatal("shorter original browser expiry was renewed", err)
	}
}

func TestBreakGlassConsumeCanonicalIntentAndSelectorAreSeparate(t *testing.T) {
	owner, _ := canonicalConsumeCodec(t)
	first, err := owner.requestIntent()
	if err != nil {
		t.Fatal(err)
	}
	changed := *owner
	changed.original.original.Scope.PolicyVersion++
	second, err := changed.requestIntent()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := first.Fields()
	b, _ := second.Fields()
	if reflect.DeepEqual(a, b) {
		t.Fatal("mutable enforcement revision was omitted from exact intent")
	}
	selector, err := owner.selectorBytes()
	if err != nil {
		t.Fatal(err)
	}
	other, err := changed.selectorBytes()
	if err != nil || !bytes.Equal(selector, other) {
		t.Fatal("mutable policy revision replaced the stable original selector", err)
	}
	changed.original.original.Transaction.Binding.ID = identity.PreAuthTransactionID(deactivationTestCommandID(t))
	other, err = changed.selectorBytes()
	if err != nil || bytes.Equal(selector, other) {
		t.Fatal("different original flow shared a selector", err)
	}
	wire, err := json.Marshal(a)
	if err != nil || bytes.Contains(wire, []byte("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB")) {
		t.Fatal("intent retained a browser credential", err)
	}
}

func TestBreakGlassConsumeCanonicalKeepsExactNativeParticipant(t *testing.T) {
	owner, _ := canonicalConsumeCodec(t)
	phase := owner.breakGlassConsumePhase
	if phase.participant() != phase {
		t.Fatal("ordinary native participant changed")
	}
	phase.registered = owner
	if phase.participant() != owner || owner.Descriptor() != kernel.SSOBreakGlassConsumeDescriptor() || !reflect.DeepEqual(owner.FeatureOperations(), []identity.FeatureOperation{kernel.SSOBreakGlassConsumeOperation()}) {
		t.Fatal("canonical participant substituted another native registration")
	}
	var _ kernel.SSOBreakGlassConsumptionContributor = owner
	var _ kernel.RequestKeyExpiryContributor = owner
}

func TestBreakGlassConsumeCanonicalHistoricalResultsNeverReveal(t *testing.T) {
	owner, binding := canonicalConsumeCodec(t)
	original, err := owner.commandBinding(binding)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.SSOBreakGlassConsumeOperation()
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeCommitted, identity.CommitOutcomeInProgress, identity.CommitOutcomeUnknown, identity.CommitOutcomeNotCommitted} {
		receipt := identity.CommandResult{Binding: original, Outcome: outcome, Feature: &identity.FeatureReceipt{Operation: op}}
		if outcome == identity.CommitOutcomeCommitted {
			receipt.AuditEventID = string(deactivationTestCommandID(t))
			receipt.Feature.BeforeVersion = owner.original.original.Scope.PolicyVersion
			receipt.Feature.AfterVersion = owner.original.original.Scope.PolicyVersion
		}
		if outcome == identity.CommitOutcomeInProgress {
			receipt.RetryAfter = time.Second
		}
		out, err := canonicalBreakGlassConsumeResult(original, owner.original.original.Scope.PolicyVersion, receipt, BreakGlassConsumeResult{}, nil)
		if err != nil || !reflect.DeepEqual(out.Receipt, receipt) || out.Consume.delivery != nil {
			t.Fatal("historical native outcome gained delivery or lost correlation", err)
		}
		if err := out.Consume.Reveal(t.Context(), func(context.Context, session.Token, session.CSRFToken) error {
			t.Fatal("historical credential revealed")
			return nil
		}); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("historical result revealed a credential", err)
		}
	}
}

func TestBreakGlassConsumeCanonicalDiagnosticsRetainNoCustody(t *testing.T) {
	owner, _ := canonicalConsumeCodec(t)
	for _, value := range []any{owner.service.config, *owner.service, BreakGlassConsumeCanonicalResult{Consume: BreakGlassConsumeResult{AuditID: "private-audit"}}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("canonical custody serialized", err)
		}
		if text := fmt.Sprintf("%#v", value); !strings.Contains(text, "redacted") || strings.Contains(text, "private-audit") || strings.Contains(text, "canonical-consume") {
			t.Fatal("canonical custody escaped diagnostic redaction")
		}
		var logs bytes.Buffer
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("canonical", "custody", value)
		if text := logs.String(); !strings.Contains(text, "redacted") || strings.Contains(text, "private-audit") || strings.Contains(text, "canonical-consume") {
			t.Fatal("canonical custody escaped structured-log redaction")
		}
	}
}
