package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
)

func keyedEnforcementRequest(t *testing.T, mode string) EnforcementUpdateKeyedRequest {
	t.Helper()
	selected, err := sso.ParseEnforcementMode(mode)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-enforcement-key"))
	if err != nil {
		t.Fatal(err)
	}
	r := EnforcementUpdateKeyedRequest{Authentication: EnforcementAdminRequest{TenantID: "tenant", OrganizationID: "organization"}, ExpectedVersion: 7, Mode: selected, Key: key}
	if mode == "required" {
		r.Provider, r.Domain = "provider", "example.com"
	}
	return r
}

func TestEnforcementUpdateKeyedRequiresConfiguredOwnerAndExactIntent(t *testing.T) {
	if _, err := NewEnforcementUpdateKeyedService(nil, nil, EnforcementUpdateKeyedConfig{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("missing native owners admitted keyed enforcement", err)
	}
	for _, service := range []*EnforcementUpdateKeyedService{nil, {}} {
		if _, err := service.Update(context.Background(), keyedEnforcementRequest(t, "required")); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("unconfigured keyed enforcement reached admission", err)
		}
	}
	for _, mode := range []string{"required", "disabled"} {
		r := keyedEnforcementRequest(t, mode)
		if err := validateEnforcementUpdateKeyedRequest(r); err != nil {
			t.Fatal("supported exact enforcement transition rejected", err)
		}
		for _, change := range []func(*EnforcementUpdateKeyedRequest){
			func(r *EnforcementUpdateKeyedRequest) { r.Key = identity.IdempotencyKey{} },
			func(r *EnforcementUpdateKeyedRequest) { r.ExpectedVersion = 0 },
			func(r *EnforcementUpdateKeyedRequest) { r.ExpectedVersion = ^uint64(0) },
			func(r *EnforcementUpdateKeyedRequest) { r.Mode = sso.EnforcementMode{} },
			func(r *EnforcementUpdateKeyedRequest) { r.Authentication.OrganizationID = "" },
			func(r *EnforcementUpdateKeyedRequest) {
				if mode == "required" {
					r.Provider = ""
				} else {
					r.Provider = "unused-provider"
				}
			},
			func(r *EnforcementUpdateKeyedRequest) { r.Domain = "Example.COM" },
		} {
			changed := r
			change(&changed)
			if err := validateEnforcementUpdateKeyedRequest(changed); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("incomplete or unsupported enforcement transition admitted", err)
			}
		}
	}
	activation := keyedEnforcementRequest(t, "required")
	activation.ExpectedVersion = ^uint64(0) - 1
	if err := validateEnforcementUpdateKeyedRequest(activation); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("activation consumed the revision reserved for emergency deactivation", err)
	}
}

func TestEnforcementUpdateKeyedIntentOmitsBrowserSecretsAndRetainsExactTransition(t *testing.T) {
	r := keyedEnforcementRequest(t, "required")
	original, err := enforcementUpdateKeyedIntent(r, "policy", "key")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Fields()
	r.Authentication.Cookie, err = session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	r.Authentication.CSRF, err = session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	current, err := enforcementUpdateKeyedIntent(r, "policy", "key")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := current.Fields()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("fresh original authentication changed retained transition intent")
	}
	for _, change := range []func(*EnforcementUpdateKeyedRequest){
		func(r *EnforcementUpdateKeyedRequest) { r.ExpectedVersion++ },
		func(r *EnforcementUpdateKeyedRequest) { r.Provider = "another-provider" },
		func(r *EnforcementUpdateKeyedRequest) { r.Domain = "other.example.com" },
		func(r *EnforcementUpdateKeyedRequest) { r.Authentication.OrganizationID = "another-organization" },
		func(r *EnforcementUpdateKeyedRequest) { r.Mode, _ = sso.ParseEnforcementMode("disabled") },
	} {
		changed := r
		change(&changed)
		intent, err := enforcementUpdateKeyedIntent(changed, "policy", "key")
		if err != nil {
			t.Fatal(err)
		}
		fields, _ := intent.Fields()
		if reflect.DeepEqual(fields, want) {
			t.Fatal("changed enforcement transition retained the original semantic intent")
		}
	}
}

func TestEnforcementUpdateKeyedCodecRetainsOriginalCommandWithoutAuthority(t *testing.T) {
	keys, err := keyring.New(map[string][]byte{"key": bytes.Repeat([]byte{0x41}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	r := keyedEnforcementRequest(t, "required")
	s := &EnforcementUpdateKeyedService{activation: &EnforcementActivationService{policyID: "policy"}, config: EnforcementUpdateKeyedConfig{Envelope: crypto, KeyReference: "key", RequestKeys: kernel.RequestKeyConfig{Namespace: "enforcement", Policy: kernel.CommandQueryPolicy{PolicyVersion: 1}}}}
	intent, err := enforcementUpdateKeyedIntent(r, "policy", "key")
	if err != nil {
		t.Fatal(err)
	}
	owner := &enforcementUpdateKeyedOwner{FeatureExecutionContributor: &enforcementActivationPhase{}, service: s, request: r, actor: "owner", intent: intent}
	binding := kernel.RequestKeyPreparationBinding{Namespace: "enforcement", Scope: kernel.RequestKeyScope{TenantID: "tenant", ActorID: "owner", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: enforcementAdminUpdate.OperationID},
		Admission: kernel.RequestKeyAdmission{CommandID: deactivationTestCommandID(t), FingerprintKeyVersion: 1}, Feature: kernel.FeatureRegistration{Contributor: enforcementAdminContributor, Operation: enforcementAdminUpdate}, PolicyVersion: 1, IntentDigest: [32]byte{0x42}}
	wire, err := owner.PrepareRequestKey(t.Context(), binding, intent)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	if owner.candidate.CommandID != binding.Admission.CommandID || bytes.Contains(wire, []byte("example.com")) {
		t.Fatal("prepared custody lost original command or exposed native input")
	}
	restarted := &enforcementUpdateKeyedOwner{FeatureExecutionContributor: &enforcementActivationPhase{}, service: s, request: r, actor: "owner", intent: intent}
	got, err := restarted.RestoreRequestKey(t.Context(), binding, wire)
	if err != nil || got != owner.candidate || restarted.candidate.CommandID != "" {
		t.Fatal("restart could not decode exact original binding without acquiring execution authority", err)
	}
	if got.RecordID != string(r.Authentication.OrganizationID) || got.UserID != "owner" || got.CorrelationID == string(got.CommandID) || !strings.HasPrefix(got.CorrelationID, "sso-enforce-keyed-v1_") || got.ValidateFor(enforcementAdminUpdate) != nil {
		t.Fatal("retained binding changed native operation, actor or organization")
	}
	// The pinned kernel's Work.StageAudit uses work_audit.go:auditSafeID for
	// correlation: at most 64 bytes, limited to [A-Za-z0-9_-].
	if len(got.CorrelationID) > 64 || strings.IndexFunc(got.CorrelationID, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) >= 0 {
		t.Fatal("keyed provenance cannot pass the native audit correlation contract")
	}
	digest, err := owner.preparationDigest(binding)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(got.CorrelationID, "sso-enforce-keyed-v1_"))
	if err != nil || !bytes.Equal(decoded, digest[:]) {
		t.Fatal("audit-safe keyed correlation truncated original preparation digest", err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC), Action: enforcementAdminUpdate.OperationID,
		Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(got.ActorID)},
		Subject: audit.SubjectInput{Type: "organization", ID: got.RecordID}, Context: audit.ContextInput{TenantID: string(got.TenantID), CorrelationID: got.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: got.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(got.CommandID), "aggregate.type": "organization", "aggregate.id": got.RecordID, "aggregate.before_version": "7", "aggregate.after_version": "8", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.FeatureAuditBindingDigest(got, enforcementAdminUpdate, "organization", seed); err != nil {
		t.Fatal("actual native audit binding rejected keyed original scope", err)
	}
	direct := got
	direct.CorrelationID = string(direct.CommandID)
	receipt := identity.CommandResult{Binding: direct, Outcome: identity.CommitOutcomeCommitted, AuditEventID: string(deactivationTestCommandID(t)),
		Feature: &identity.FeatureReceipt{Operation: enforcementAdminUpdate, BeforeVersion: r.ExpectedVersion, AfterVersion: r.ExpectedVersion + 1}}
	if _, err := enforcementUpdateKeyedResult(r, got, receipt, nil); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("independent direct-native transition substituted for original keyed receipt", err)
	}
	for _, change := range []func(*kernel.RequestKeyPreparationBinding){
		func(b *kernel.RequestKeyPreparationBinding) { b.IntentDigest[0]++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Admission.CommandID = deactivationTestCommandID(t) },
	} {
		changed := binding
		change(&changed)
		other, err := owner.commandBinding(changed)
		if err != nil || other.CorrelationID == got.CorrelationID {
			t.Fatal("another immutable preparation reused original keyed provenance", err)
		}
	}
	storedDirect, err := json.Marshal(enforcementUpdateKeyedStored{providerStoredBinding(direct), r.ExpectedVersion, r.Mode.Name(), r.Provider, r.Domain})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(storedDirect)
	aad, err := owner.requestContext(binding)
	if err != nil {
		t.Fatal(err)
	}
	sealedDirect, err := crypto.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: storedDirect, KeyReference: "key", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	directWire, err := sealedDirect.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(directWire)
	if restored, err := restarted.RestoreRequestKey(t.Context(), binding, directWire); !errors.Is(err, sso.ErrUnavailable) || restored.CommandID != "" {
		t.Fatal("authenticated direct-native binding was accepted as exact keyed custody", err)
	}
}

func TestEnforcementUpdateKeyedProjectsOnlyExactHistoricalReceipt(t *testing.T) {
	for _, mode := range []string{"required", "disabled"} {
		r := keyedEnforcementRequest(t, mode)
		binding := deactivationTestBinding(t)
		binding.TenantID, binding.RecordID = r.Authentication.TenantID, string(r.Authentication.OrganizationID)
		receipt := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: string(deactivationTestCommandID(t)),
			Feature: &identity.FeatureReceipt{Operation: enforcementAdminUpdate, BeforeVersion: r.ExpectedVersion, AfterVersion: r.ExpectedVersion + 1}}
		if err := receipt.Validate(); err != nil {
			t.Fatal("invalid native feature receipt fixture", err)
		}
		out, err := enforcementUpdateKeyedResult(r, binding, receipt, nil)
		policy, policyErr := out.Policy.Spec()
		if err != nil || policyErr != nil || !reflect.DeepEqual(out.Receipt, receipt) || policy.Mode.Name() != mode || policy.Version != r.ExpectedVersion+1 || policy.TenantID != binding.TenantID || string(policy.OrganizationID) != binding.RecordID {
			t.Fatal("exact native receipt did not yield its original historical policy", err, policyErr)
		}
		changed := r
		changed.ExpectedVersion++
		if _, err := enforcementUpdateKeyedResult(changed, binding, receipt, nil); !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal("another historical transition acquired original success", err)
		}
		unknown := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: enforcementAdminUpdate}}
		unknownErr := identity.UnknownCommitError{CommandID: binding.CommandID}
		out, err = enforcementUpdateKeyedResult(r, binding, unknown, unknownErr)
		if _, policyErr := out.Policy.Spec(); policyErr == nil || !errors.Is(err, unknownErr) || !reflect.DeepEqual(out.Receipt, unknown) {
			t.Fatal("unknown native outcome fabricated policy or lost original receipt", err)
		}
		foreign := receipt
		foreign.Binding.CommandID = deactivationTestCommandID(t)
		if _, err := enforcementUpdateKeyedResult(r, binding, foreign, nil); !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal("another original command acquired historical success", err)
		}
	}
}

func TestEnforcementUpdateKeyedRequestBindsRootTransitionToAuthenticatedScope(t *testing.T) {
	for _, mode := range []string{"required", "disabled"} {
		want := keyedEnforcementRequest(t, mode)
		root := want.transition()
		got, err := NewEnforcementUpdateKeyedRequest(want.Authentication, root)
		if err != nil || !reflect.DeepEqual(got, want) || got.transition() != root {
			t.Fatalf("%s root transition not mapped exactly: %v", mode, err)
		}
		for name, change := range map[string]func(*EnforcementAdminRequest, *sso.EnforcementUpdateRequest){
			"other tenant": func(a *EnforcementAdminRequest, _ *sso.EnforcementUpdateRequest) { a.TenantID = "other-tenant" },
			"other organization": func(_ *EnforcementAdminRequest, r *sso.EnforcementUpdateRequest) {
				r.OrganizationID = "other-organization"
			},
			"invalid transition": func(_ *EnforcementAdminRequest, r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = 0 },
		} {
			auth, transition := want.Authentication, root
			change(&auth, &transition)
			if got, err := NewEnforcementUpdateKeyedRequest(auth, transition); !errors.Is(err, sso.ErrInvalidInput) || got != (EnforcementUpdateKeyedRequest{}) {
				t.Fatalf("%s %s admitted: %v", mode, name, err)
			}
		}
	}
}
