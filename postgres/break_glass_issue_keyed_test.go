package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock/manual"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
)

func keyedBreakGlassRequest(t *testing.T) BreakGlassIssueKeyedRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("original-break-glass-issue"))
	if err != nil {
		t.Fatal(err)
	}
	return BreakGlassIssueKeyedRequest{Authentication: EnforcementAdminRequest{TenantID: "tenant", OrganizationID: "organization"},
		PolicyVersion: 7, Recipient: "recipient", Reason: "approved recovery exercise", Key: key}
}

func TestBreakGlassIssueKeyedRejectsMissingNativeOwnerAndIncompleteIntent(t *testing.T) {
	if _, err := NewBreakGlassIssueKeyedService(nil, BreakGlassIssueKeyedConfig{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("missing issue owner admitted keyed issuance", err)
	}
	for _, service := range []*BreakGlassIssueKeyedService{nil, {}} {
		if _, err := service.Issue(context.Background(), keyedBreakGlassRequest(t)); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("unconfigured issuance reached native admission", err)
		}
	}
	for _, change := range []func(*BreakGlassIssueKeyedRequest){
		func(r *BreakGlassIssueKeyedRequest) { r.Key = identity.IdempotencyKey{} },
		func(r *BreakGlassIssueKeyedRequest) { r.PolicyVersion = 0 },
		func(r *BreakGlassIssueKeyedRequest) { r.PolicyVersion = ^uint64(0) },
		func(r *BreakGlassIssueKeyedRequest) { r.Recipient = "" },
		func(r *BreakGlassIssueKeyedRequest) { r.Authentication.OrganizationID = "" },
		func(r *BreakGlassIssueKeyedRequest) { r.Reason = "\n" },
	} {
		r := keyedBreakGlassRequest(t)
		change(&r)
		if err := validateBreakGlassIssueKeyedRequest(r); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("incomplete issuance intent admitted", err)
		}
	}
}

func TestBreakGlassIssueKeyedPreservesNativeCommitCheckDuringRecovery(t *testing.T) {
	native := &breakGlassIssuePhase{}
	owner := &breakGlassIssueKeyedOwner{FeatureExecutionContributor: native}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{owner})
	if err != nil {
		t.Fatal("register exact keyed native break-glass participant", err)
	}
	descriptors := registry.Descriptors()
	if len(descriptors) != 1 || descriptors[0] != kernel.SSOBreakGlassIssueDescriptor() {
		t.Fatal("keyed wrapper changed the sole native feature owner")
	}
	// The native recovery plan validator requires this interface on the exact
	// registered participant, not merely on its embedded dynamic implementation.
	final, ok := any(owner).(kernel.FeatureCommitContributor)
	if !ok {
		t.Fatal("registered keyed break-glass owner lost native final-commit interface")
	}
	// Use the actual native phase, not a permissive replacement: absent original
	// authority must still deny through the registered wrapper's dispatch path.
	if err := final.CheckFeatureCommit(t.Context(), kernel.Work{}, identity.Command{}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("keyed wrapper bypassed native original-authority commit check", err)
	}
}

func TestBreakGlassIssueKeyedIntentKeepsExactReasonAndOmitsBrowserSecrets(t *testing.T) {
	r := keyedBreakGlassRequest(t)
	base := &BreakGlassIssueService{config: BreakGlassIssueConfig{PolicyID: "policy", ReasonCommitmentKey: [32]byte{1}, KeyReference: "key"}}
	want, err := breakGlassIssueKeyedIntent(r, base)
	if err != nil {
		t.Fatal(err)
	}
	r.Authentication.Cookie, err = session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	r.Authentication.CSRF, err = session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	got, err := breakGlassIssueKeyedIntent(r, base)
	if err != nil {
		t.Fatal(err)
	}
	wantFields, _ := want.Fields()
	gotFields, _ := got.Fields()
	if !reflect.DeepEqual(gotFields, wantFields) {
		t.Fatal("renewed browser proof changed original intent")
	}
	for _, field := range gotFields {
		if field.Value.Text == r.Reason || bytes.Equal(field.Value.Bytes, []byte(r.Reason)) {
			t.Fatal("raw reason entered native request intent")
		}
	}
	for _, change := range []func(*BreakGlassIssueKeyedRequest){
		func(r *BreakGlassIssueKeyedRequest) { r.PolicyVersion++ },
		func(r *BreakGlassIssueKeyedRequest) { r.Recipient = "another-recipient" },
		func(r *BreakGlassIssueKeyedRequest) { r.Authentication.OrganizationID = "another-organization" },
		func(r *BreakGlassIssueKeyedRequest) { r.Reason += " changed" },
	} {
		changed := r
		change(&changed)
		other, err := breakGlassIssueKeyedIntent(changed, base)
		if err != nil {
			t.Fatal(err)
		}
		fields, _ := other.Fields()
		if reflect.DeepEqual(fields, wantFields) {
			t.Fatal("changed issuance input retained original request intent")
		}
	}
}

func keyedBreakGlassCodec(t *testing.T) (*breakGlassIssueKeyedOwner, kernel.RequestKeyPreparationBinding) {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"key": bytes.Repeat([]byte{0x41}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	r := keyedBreakGlassRequest(t)
	base := &BreakGlassIssueService{config: BreakGlassIssueConfig{Envelope: crypto, KeyReference: "key", PolicyID: "policy", PolicyVersion: 1, ReasonCommitmentKey: [32]byte{1}}}
	s := &BreakGlassIssueKeyedService{issue: base, config: BreakGlassIssueKeyedConfig{RequestKeys: kernel.RequestKeyConfig{Namespace: "break-glass", Policy: kernel.CommandQueryPolicy{PolicyVersion: 1}}}}
	intent, err := breakGlassIssueKeyedIntent(r, base)
	if err != nil {
		t.Fatal(err)
	}
	owner := &breakGlassIssueKeyedOwner{FeatureExecutionContributor: &breakGlassIssuePhase{}, service: s, request: r, actor: "owner", intent: intent,
		deadline: time.Date(2026, 12, 15, 12, 5, 0, 0, time.UTC)}
	op := kernel.SSOBreakGlassIssueOperation()
	binding := kernel.RequestKeyPreparationBinding{Namespace: "break-glass", Scope: kernel.RequestKeyScope{TenantID: "tenant", ActorID: "owner", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID},
		Admission: kernel.RequestKeyAdmission{CommandID: deactivationTestCommandID(t), FingerprintKeyVersion: 1},
		Feature:   kernel.FeatureRegistration{Contributor: kernel.SSOBreakGlassIssueDescriptor(), Operation: op}, PolicyVersion: 1, IntentDigest: [32]byte{0x42}}
	return owner, binding
}

func TestBreakGlassIssueKeyedCodecRestartsWithoutCandidateOrCredential(t *testing.T) {
	owner, binding := keyedBreakGlassCodec(t)
	wire, err := owner.PrepareRequestKey(t.Context(), binding, owner.intent)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	restarted := *owner
	restarted.candidate = identity.CommandBinding{}
	restarted.deadline = time.Time{}
	original, deadline, err := restarted.RestoreRequestKeyExpiry(t.Context(), binding, wire)
	if err != nil || original != owner.candidate || deadline != owner.deadline || restarted.candidate.CommandID != "" {
		t.Fatal("restart lost immutable original or gained fresh issuance custody", err)
	}
	if original.UserID != owner.request.Recipient || original.ActorID != "owner" || original.CorrelationID == string(original.CommandID) || len(original.CorrelationID) > 64 || !strings.HasPrefix(original.CorrelationID, "sso-issue-keyed-v1_") {
		t.Fatal("keyed custody failed exact actor/recipient or audit-safe provenance")
	}
	if bytes.Contains(wire, []byte(owner.request.Reason)) || bytes.Contains(wire, []byte("recipient")) {
		t.Fatal("native request input escaped its envelope")
	}
	for _, change := range []func(*kernel.RequestKeyPreparationBinding){
		func(b *kernel.RequestKeyPreparationBinding) { b.IntentDigest[0]++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Admission.CommandID = deactivationTestCommandID(t) },
		func(b *kernel.RequestKeyPreparationBinding) { b.Admission.FingerprintKeyVersion++ },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.ActorID = "another-owner" },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.TenantID = "another-tenant" },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.Method = "PATCH" },
		func(b *kernel.RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.sso.break-glass.consume" },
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
	for _, change := range []func(*breakGlassIssueKeyedOwner){
		func(p *breakGlassIssueKeyedOwner) { p.request.Reason += " changed" },
		func(p *breakGlassIssueKeyedOwner) { p.request.PolicyVersion++ },
		func(p *breakGlassIssueKeyedOwner) { p.request.Recipient = "another-recipient" },
		func(p *breakGlassIssueKeyedOwner) { p.request.Authentication.OrganizationID = "another-organization" },
	} {
		changed := restarted
		change(&changed)
		if got, err := changed.RestoreRequestKey(t.Context(), binding, wire); err == nil || got.CommandID != "" {
			t.Fatal("changed native input decoded another exact issuance origin")
		}
	}
}

func TestBreakGlassIssueKeyedHistoricalOutcomesNeverRecoverReveal(t *testing.T) {
	owner, binding := keyedBreakGlassCodec(t)
	original, err := owner.commandBinding(binding)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.SSOBreakGlassIssueOperation()
	receipt := identity.CommandResult{Binding: original, Outcome: identity.CommitOutcomeCommitted, AuditEventID: string(deactivationTestCommandID(t)),
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 7}}
	out, err := breakGlassIssueKeyedResult(owner.request, original, receipt, BreakGlassIssueResult{}, nil)
	if err != nil || !reflect.DeepEqual(out.Receipt, receipt) || out.Issue.reveal != nil {
		t.Fatal("historical commit lost receipt or gained reveal", err)
	}
	if err := out.Issue.Reveal(t.Context(), func(context.Context, []byte) error { t.Fatal("historical credential disclosed"); return nil }); !errors.Is(err, sso.ErrConflict) {
		t.Fatal(err)
	}
	unknown := identity.CommandResult{Binding: original, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: op}}
	unknownErr := identity.UnknownCommitError{CommandID: original.CommandID}
	out, err = breakGlassIssueKeyedResult(owner.request, original, unknown, BreakGlassIssueResult{}, unknownErr)
	if !errors.Is(err, unknownErr) || out.Receipt.Outcome != identity.CommitOutcomeUnknown || out.Issue.reveal != nil {
		t.Fatal("unknown mapping fabricated a credential or lost correlation", err)
	}
	absent := unknown
	absent.Outcome = identity.CommitOutcomeNotCommitted
	out, err = breakGlassIssueKeyedResult(owner.request, original, absent, BreakGlassIssueResult{reveal: &breakGlassDisclosure{}}, nil)
	if err != nil || out.Receipt.Outcome != identity.CommitOutcomeNotCommitted || out.Issue.reveal != nil {
		t.Fatal("native expiry fence lost noncommit or acquired a fresh disclosure", err)
	}
	direct := receipt
	direct.Binding.CorrelationID = string(original.CommandID)
	if _, err := breakGlassIssueKeyedResult(owner.request, original, direct, BreakGlassIssueResult{}, nil); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("direct command substituted for keyed receipt", err)
	}
	wrong := receipt
	wrong.Feature = &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 8}
	if _, err := breakGlassIssueKeyedResult(owner.request, original, wrong, BreakGlassIssueResult{}, nil); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("policy-changing receipt substituted for issue-only receipt", err)
	}
}

func TestBreakGlassIssueKeyedDiagnosticsNeverSerializeInputOrDisclosure(t *testing.T) {
	r := keyedBreakGlassRequest(t)
	for _, value := range []any{r, BreakGlassIssueKeyedConfig{}, BreakGlassIssueKeyedResult{}, BreakGlassIssueKeyedService{}} {
		if text := fmt.Sprintf("%+v", value); strings.Contains(text, r.Reason) || strings.Contains(text, string(r.Recipient)) {
			t.Fatal("diagnostics disclosed native issuance input")
		}
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("keyed issuance accepted generic serialization", err)
		}
	}
}

func TestBreakGlassIssueKeyedRequestBindsRootRequestToAuthenticatedScope(t *testing.T) {
	want := keyedBreakGlassRequest(t)
	root := want.operation()
	got, err := NewBreakGlassIssueKeyedRequest(want.Authentication, root)
	if err != nil || !reflect.DeepEqual(got, want) || got.operation() != root {
		t.Fatalf("root request not mapped exactly: %v", err)
	}
	for name, change := range map[string]func(*EnforcementAdminRequest, *sso.BreakGlassIssueRequest){
		"other tenant": func(a *EnforcementAdminRequest, _ *sso.BreakGlassIssueRequest) { a.TenantID = "other-tenant" },
		"other organization": func(_ *EnforcementAdminRequest, r *sso.BreakGlassIssueRequest) {
			r.OrganizationID = "other-organization"
		},
		"invalid reason": func(_ *EnforcementAdminRequest, r *sso.BreakGlassIssueRequest) { r.Reason = "forged\nline" },
	} {
		auth, request := want.Authentication, root
		change(&auth, &request)
		if got, err := NewBreakGlassIssueKeyedRequest(auth, request); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(got, BreakGlassIssueKeyedRequest{}) {
			t.Fatalf("%s admitted: %v", name, err)
		}
	}
}

func TestBreakGlassIssueKeyedOperationCarriesCredentialOnlyWithCustody(t *testing.T) {
	receipt := identity.CommandResult{}
	without := BreakGlassIssueKeyedResult{Receipt: receipt, Issue: BreakGlassIssueResult{AuditID: "audit", ExpiresAt: time.Unix(10, 0).UTC()}}
	got := without.Operation()
	if got.Credential != nil || got.AuditID != "audit" || !got.ExpiresAt.Equal(without.Issue.ExpiresAt) {
		t.Fatal("result without custody projected a credential or lost metadata")
	}
	with := without
	with.Issue.reveal = &breakGlassDisclosure{}
	credential := with.Operation().Credential
	if credential == nil {
		t.Fatal("fresh original custody not projected")
	}
	called := false
	if err := credential.Reveal(context.Background(), func(context.Context, []byte) error { called = true; return nil }); err == nil || called {
		t.Fatal("unusable custody revealed through the root credential", err)
	}
}

func TestBreakGlassIssueRootCredentialRevealsLiveCustodyOnce(t *testing.T) {
	keys, err := keyring.New(map[string][]byte{"key": bytes.Repeat([]byte{0x41}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/break-glass", "command": "command", "binding": "binding"})
	if err != nil {
		t.Fatal(err)
	}
	proof := []byte("exact-original-break-glass-proof")
	sealed, err := crypto.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: proof, KeyReference: "key", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	expires := issued.Add(15 * time.Minute)
	fresh := BreakGlassIssueKeyedResult{Issue: BreakGlassIssueResult{AuditID: "audit", ExpiresAt: expires, reveal: &breakGlassDisclosure{
		issuedAt: issued, expiresAt: expires, maximum: time.Second, clock: manual.NewFixed(issued.Add(time.Minute)),
		envelope: crypto, context: aad, sealed: sealed,
	}}}
	first, copied := fresh.Operation().Credential, fresh.Operation().Credential
	if first == nil || copied == nil {
		t.Fatal("fresh custody not projected")
	}
	var got []byte
	if err := first.Reveal(t.Context(), func(_ context.Context, plain []byte) error { got = bytes.Clone(plain); return nil }); err != nil || !bytes.Equal(got, proof) {
		t.Fatal("first reveal did not lend the exact original proof", err)
	}
	for name, again := range map[string]sso.BreakGlassCredential{"same": first, "copy": copied} {
		if err := again.Reveal(t.Context(), func(context.Context, []byte) error { t.Fatal("second reveal disclosed"); return nil }); !errors.Is(err, sso.ErrConflict) {
			t.Fatalf("%s second reveal = %v, want ErrConflict", name, err)
		}
	}

	owner, binding := keyedBreakGlassCodec(t)
	original, err := owner.commandBinding(binding)
	if err != nil {
		t.Fatal(err)
	}
	receipt := identity.CommandResult{Binding: original, Outcome: identity.CommitOutcomeCommitted, AuditEventID: string(deactivationTestCommandID(t)),
		Feature: &identity.FeatureReceipt{Operation: kernel.SSOBreakGlassIssueOperation(), BeforeVersion: 7, AfterVersion: 7}}
	replayed, err := breakGlassIssueKeyedResult(owner.request, original, receipt, BreakGlassIssueResult{}, nil)
	if err != nil || replayed.Operation().Credential != nil || replayed.Operation().AuditID != receipt.AuditEventID {
		t.Fatal("replayed or recovered commit projected a credential", err)
	}
}

func TestBreakGlassIssueKeyedIntentBindsOnlyAShortenedExpiry(t *testing.T) {
	base := &BreakGlassIssueService{config: BreakGlassIssueConfig{PolicyID: "policy", ReasonCommitmentKey: [32]byte{1}, KeyReference: "key"}}
	r := keyedBreakGlassRequest(t)
	original, err := breakGlassIssueKeyedIntent(r, base)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := original.Fields()
	for _, f := range fields {
		if f.Name == "expires-at" {
			t.Fatal("default expiry changed the original seven-field intent")
		}
	}
	shortened := r
	shortened.ExpiresAt = time.Unix(1_900_000_000, 0).UTC()
	first, err := breakGlassIssueKeyedIntent(shortened, base)
	if err != nil {
		t.Fatal(err)
	}
	other := shortened
	other.ExpiresAt = shortened.ExpiresAt.Add(time.Minute)
	second, err := breakGlassIssueKeyedIntent(other, base)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := first.Fields()
	b, _ := second.Fields()
	if len(a) != len(fields)+1 || reflect.DeepEqual(a, b) || reflect.DeepEqual(a, fields) {
		t.Fatal("a shortened expiry is not bound into the keyed intent")
	}
	if err := validateBreakGlassIssueKeyedRequest(shortened); err != nil {
		t.Fatal("whole-second UTC expiry refused", err)
	}
	shortened.ExpiresAt = shortened.ExpiresAt.Add(time.Millisecond)
	if err := validateBreakGlassIssueKeyedRequest(shortened); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("subsecond expiry admitted", err)
	}
	utf8Recipient := r
	utf8Recipient.Recipient = "empfänger"
	if err := validateBreakGlassIssueKeyedRequest(utf8Recipient); err != nil {
		t.Fatal("identity-profile UTF-8 recipient refused", err)
	}
}

func TestBreakGlassIssueKeyedRefusesAnOutOfBoundExpiryBeforeTheKey(t *testing.T) {
	evaluated := time.Date(2026, 12, 23, 12, 0, 0, 900_000_000, time.UTC)
	admission := EnforcementAdminAdmission{state: &enforcementAdminEvidence{evaluated: evaluated}}
	issued := evaluated.Truncate(time.Second)
	r := keyedBreakGlassRequest(t)
	for name, c := range map[string]struct {
		at time.Time
		ok bool
	}{
		"default":         {time.Time{}, true},
		"shortened":       {issued.Add(5 * time.Minute), true},
		"exact bound":     {issued.Add(15 * time.Minute), true},
		"above the bound": {issued.Add(15*time.Minute + time.Second), false},
		"at issuance":     {issued, false},
		"in the past":     {issued.Add(-time.Minute), false},
	} {
		r.ExpiresAt = c.at
		err := breakGlassIssueKeyedExpiry(admission, r)
		if c.ok != (err == nil) || !c.ok && !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	if err := breakGlassIssueKeyedExpiry(EnforcementAdminAdmission{}, r); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("unobserved admission admitted an expiry check", err)
	}
}
